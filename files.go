package canvasauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
)

const (
	maxDownloadRedirects = 10
	maxUploadInitBytes   = 1 << 20 // 1 MiB cap for upload initiation JSON
)

// DownloadMeta describes the completed file stream written by DownloadFile or DownloadURL.
type DownloadMeta struct {
	FileID       int64  `json:"file_id,omitempty"`
	Filename     string `json:"filename,omitempty"`
	ContentType  string `json:"content_type,omitempty"`
	BytesWritten int64  `json:"bytes_written"`
}

// UploadRequest describes a Canvas 3-step file upload.
type UploadRequest struct {
	// InitPath is the origin-relative Canvas upload initiation endpoint
	// (e.g. CourseFilesUploadPath, FolderFilesUploadPath, SelfFilesUploadPath, or SubmissionFilesUploadPath).
	InitPath         string
	Name             string
	ContentType      string
	Size             int64
	ParentFolderPath string
	OnDuplicate      string // optional: "overwrite" or "rename"
	Body             io.Reader
}

// CourseFilesUploadPath returns the Canvas upload initiation path for a course's files.
func CourseFilesUploadPath(courseID int64) (string, error) {
	if courseID <= 0 {
		return "", errors.New("canvasauth: courseID must be positive")
	}
	return fmt.Sprintf("/api/v1/courses/%d/files", courseID), nil
}

// FolderFilesUploadPath returns the Canvas upload initiation path for a specific folder.
func FolderFilesUploadPath(folderID int64) (string, error) {
	if folderID <= 0 {
		return "", errors.New("canvasauth: folderID must be positive")
	}
	return fmt.Sprintf("/api/v1/folders/%d/files", folderID), nil
}

// SelfFilesUploadPath returns the Canvas upload initiation path for the authenticated user's personal files.
func SelfFilesUploadPath() string {
	return "/api/v1/users/self/files"
}

// SubmissionFilesUploadPath returns the Canvas upload initiation path for an assignment submission attachment.
func SubmissionFilesUploadPath(courseID, assignmentID int64) (string, error) {
	if courseID <= 0 || assignmentID <= 0 {
		return "", errors.New("canvasauth: courseID and assignmentID must be positive")
	}
	return fmt.Sprintf("/api/v1/courses/%d/assignments/%d/submissions/self/files", courseID, assignmentID), nil
}

// SanitizeFilename returns a safe single path component derived from name, rejecting
// traversal segments, path separators, NUL bytes, and control characters.
func SanitizeFilename(name string) (string, error) {
	s := strings.TrimSpace(name)
	if s == "" || s == "." || s == ".." {
		return "", errors.New("canvasauth: filename is empty or unsafe")
	}
	if strings.ContainsAny(s, "/\\") {
		return "", errors.New("canvasauth: filename must not contain path separators")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", errors.New("canvasauth: filename contains control characters")
		}
	}
	return s, nil
}

// storageHTTPClient returns a cookie-free, redirect-disabled HTTP client for external storage origins.
func (c *Client) storageHTTPClient() *http.Client {
	cp := *c.httpClient
	cp.Jar = nil
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func (c *Client) doCanvasDownloadHop(ctx context.Context, targetURL string, snap AuthSnapshot) (*http.Response, error) {
	token := snap.AccessToken
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, errors.New("canvasauth: failed to build download request")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("User-Agent", c.userAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("canvasauth: download request failed: %w", sanitizeTransportErr(err))
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
			_ = resp.Body.Close()

			newSnap, refreshErr := c.tokens.RefreshSnapshotAfter401(ctx, token)
			if refreshErr != nil {
				return nil, refreshErr
			}
			newOrigin, normErr := normalizeOrigin(newSnap.BaseURL, c.allowInsecure)
			if normErr != nil || newOrigin != snap.BaseURL {
				return nil, errors.New("canvasauth: session origin changed during token refresh")
			}
			if newSnap.AccessToken == "" {
				return nil, ErrNotLoggedIn
			}
			token = newSnap.AccessToken
			continue
		}
		return resp, nil
	}
	return nil, errors.New("canvasauth: exhausted download attempts")
}

// DownloadFile fetches file metadata from Canvas and streams the file contents into dst.
// Canvas credentials are never forwarded to redirected external storage origins (S3 / CDN).
func (c *Client) DownloadFile(ctx context.Context, fileID int64, dst io.Writer) (DownloadMeta, error) {
	if dst == nil {
		return DownloadMeta{}, errors.New("canvasauth: destination writer is required")
	}
	f, err := c.GetFile(ctx, fileID)
	if err != nil {
		return DownloadMeta{}, err
	}

	targetURL := strings.TrimSpace(f.URL)
	if targetURL == "" {
		snap, err := c.acquireSnapshot(ctx)
		if err != nil {
			return DownloadMeta{}, err
		}
		targetURL = fmt.Sprintf("%s/files/%d/download?download_frd=1", snap.BaseURL, fileID)
	}

	meta, err := c.DownloadURL(ctx, targetURL, dst)
	if err != nil {
		return meta, err
	}
	meta.FileID = f.ID
	if f.DisplayName != "" {
		meta.Filename = f.DisplayName
	} else if f.Filename != "" {
		meta.Filename = f.Filename
	}
	if meta.ContentType == "" {
		meta.ContentType = f.ContentType
	}
	return meta, nil
}

// DownloadURL streams a Canvas or Canvas-signed storage URL into dst.
// Redirects are validated hop-by-hop: HTTPS downgrades and login redirects are rejected,
// and once a hop leaves the Canvas origin onto external storage, Canvas credentials are
// never attached on that hop or any subsequent hop.
func (c *Client) DownloadURL(ctx context.Context, rawURL string, dst io.Writer) (DownloadMeta, error) {
	if dst == nil {
		return DownloadMeta{}, errors.New("canvasauth: destination writer is required")
	}
	curU, err := parseAbsoluteURL(rawURL, c.allowInsecure)
	if err != nil {
		return DownloadMeta{}, errors.New("canvasauth: invalid download URL")
	}

	snap, err := c.acquireSnapshot(ctx)
	if err != nil {
		return DownloadMeta{}, err
	}
	canvasBaseU, err := parseAbsoluteURL(snap.BaseURL, c.allowInsecure)
	if err != nil {
		return DownloadMeta{}, err
	}

	storageHC := c.storageHTTPClient()
	// One-way boundary: once we target an external storage host, never attach Canvas credentials again.
	leftCanvasOrigin := !sameOriginURL(curU, canvasBaseU)

	for hop := 0; hop <= maxDownloadRedirects; hop++ {
		if !leftCanvasOrigin && !sameOriginURL(curU, canvasBaseU) {
			leftCanvasOrigin = true
		}

		var resp *http.Response
		if !leftCanvasOrigin {
			if hasUnsafePathSegments(curU.EscapedPath()) {
				return DownloadMeta{}, errors.New("canvasauth: download URL contains unsafe path segments")
			}
			resp, err = c.doCanvasDownloadHop(ctx, curU.String(), snap)
			if err != nil {
				return DownloadMeta{}, err
			}
		} else {
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, curU.String(), nil)
			if reqErr != nil {
				return DownloadMeta{}, errors.New("canvasauth: failed to build storage download request")
			}
			req.Header.Set("User-Agent", c.userAgent)
			resp, err = storageHC.Do(req)
			if err != nil {
				return DownloadMeta{}, fmt.Errorf("canvasauth: download request failed: %w", sanitizeTransportErr(err))
			}
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
			_ = resp.Body.Close()

			if loc == "" {
				return DownloadMeta{}, errors.New("canvasauth: download redirect missing Location header")
			}
			if looksLikeLoginRedirect(loc) {
				return DownloadMeta{}, &AuthError{
					Op:          "download",
					StatusCode:  resp.StatusCode,
					Description: "download redirected to login",
					Err:         ErrReauthRequired,
				}
			}
			if hop == maxDownloadRedirects {
				return DownloadMeta{}, errors.New("canvasauth: download exceeded redirect limit")
			}
			ref, parseErr := url.Parse(loc)
			if parseErr != nil || ref.User != nil {
				return DownloadMeta{}, errors.New("canvasauth: malformed download redirect Location")
			}
			nextU := curU.ResolveReference(ref)
			if _, validErr := parseAbsoluteURL(nextU.String(), c.allowInsecure); validErr != nil {
				return DownloadMeta{}, errors.New("canvasauth: invalid or downgraded download redirect URL")
			}
			// Never allow an HTTPS -> HTTP downgrade even when allowInsecure is enabled.
			if asciiLower(curU.Scheme) == "https" && asciiLower(nextU.Scheme) != "https" {
				return DownloadMeta{}, errors.New("canvasauth: download redirect HTTPS downgrade rejected")
			}
			curU = nextU
			continue
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := newFixedAPIError(http.MethodGet, "/files/download", resp)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
			_ = resp.Body.Close()
			return DownloadMeta{}, apiErr
		}

		n, copyErr := io.Copy(dst, resp.Body)
		closeErr := resp.Body.Close()
		meta := DownloadMeta{
			ContentType:  resp.Header.Get("Content-Type"),
			BytesWritten: n,
		}
		if copyErr != nil {
			return meta, fmt.Errorf("canvasauth: stream download failed: %w", sanitizeTransportErr(copyErr))
		}
		if closeErr != nil {
			return meta, fmt.Errorf("canvasauth: close download stream: %w", sanitizeTransportErr(closeErr))
		}
		return meta, nil
	}

	return DownloadMeta{}, errors.New("canvasauth: download exceeded redirect limit")
}

// paramPair preserves exact JSON key order for S3/InstFS pre-signed multipart uploads.
type paramPair struct {
	Key   string
	Value string
}

type orderedUploadParams []paramPair

func (p *orderedUploadParams) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		*p = nil
		return nil
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("upload_params must be a JSON object")
	}
	var out []paramPair
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := kTok.(string)
		if !ok {
			return errors.New("upload_params key must be string")
		}
		vTok, err := dec.Token()
		if err != nil {
			return err
		}
		switch v := vTok.(type) {
		case string:
			out = append(out, paramPair{Key: key, Value: v})
		case json.Number:
			out = append(out, paramPair{Key: key, Value: v.String()})
		case bool:
			out = append(out, paramPair{Key: key, Value: strconv.FormatBool(v)})
		case nil:
			// Omit null values rather than sending literal "null".
		default:
			return errors.New("upload_params value must be scalar")
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	*p = out
	return nil
}

type uploadInitResponse struct {
	UploadURL    string              `json:"upload_url"`
	UploadParams orderedUploadParams `json:"upload_params"`
	FileParam    string              `json:"file_param"`
}

// Upload performs Canvas's 3-step file upload protocol:
//  1. Authenticated POST to req.InitPath on Canvas to obtain upload_url and upload_params.
//  2. Credential-free streaming multipart POST to upload_url with upload_params in received order
//     and the file part strictly last (exact Content-Length, no redirects, no replay).
//  3. Finalize on the Canvas origin (authenticated GET on 3xx Location, or decode File on 201/200).
func (c *Client) Upload(ctx context.Context, req UploadRequest) (File, error) {
	if err := validateRelativePath(req.InitPath); err != nil {
		return File{}, err
	}
	safeName, err := SanitizeFilename(req.Name)
	if err != nil {
		return File{}, err
	}
	if req.Size < 0 {
		return File{}, errors.New("canvasauth: upload Size must be non-negative")
	}
	if req.Body == nil {
		return File{}, errors.New("canvasauth: upload Body is required")
	}
	if req.OnDuplicate != "" && req.OnDuplicate != "overwrite" && req.OnDuplicate != "rename" {
		return File{}, errors.New("canvasauth: upload OnDuplicate must be \"overwrite\" or \"rename\"")
	}
	contentType := strings.TrimSpace(req.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if strings.ContainsAny(contentType, "\r\n") {
		return File{}, errors.New("canvasauth: upload ContentType contains invalid characters")
	}

	// Step 1: Initiate upload on Canvas (POST, never retried).
	snap, err := c.acquireSnapshot(ctx)
	if err != nil {
		return File{}, err
	}
	canvasBaseU, err := parseAbsoluteURL(snap.BaseURL, c.allowInsecure)
	if err != nil {
		return File{}, err
	}

	initForm := url.Values{}
	initForm.Set("name", safeName)
	initForm.Set("size", strconv.FormatInt(req.Size, 10))
	initForm.Set("content_type", contentType)
	if req.ParentFolderPath != "" {
		initForm.Set("parent_folder_path", req.ParentFolderPath)
	}
	if req.OnDuplicate != "" {
		initForm.Set("on_duplicate", req.OnDuplicate)
	}

	initFullURL, initCleanPath, err := buildAPIURL(snap.BaseURL, req.InitPath, nil)
	if err != nil {
		return File{}, err
	}
	initResp, err := c.doCanvasURL(ctx, http.MethodPost, initFullURL, initCleanPath, snap, "application/x-www-form-urlencoded", strings.NewReader(initForm.Encode()), false, false)
	if err != nil {
		return File{}, err
	}
	initRaw, _, readErr := readBoundedJSONWithLimit(initResp.Body, maxUploadInitBytes)
	_ = initResp.Body.Close()
	if readErr != nil {
		return File{}, readErr
	}

	var initData uploadInitResponse
	if err := json.Unmarshal(initRaw, &initData); err != nil {
		return File{}, errors.New("canvasauth: failed to decode upload initiation response")
	}
	uploadU, err := parseAbsoluteURL(initData.UploadURL, c.allowInsecure)
	if err != nil {
		return File{}, errors.New("canvasauth: upload initiation returned invalid upload_url")
	}
	fileParam := strings.TrimSpace(initData.FileParam)
	if fileParam == "" {
		fileParam = "file"
	}

	// Step 2: Credential-free streaming multipart POST to storage upload_url with file part strictly last.
	boundary, err := randomBoundary()
	if err != nil {
		return File{}, err
	}
	prefix, suffix, err := buildMultipartEnvelope(boundary, initData.UploadParams, fileParam, safeName, contentType)
	if err != nil {
		return File{}, err
	}

	exactBody := &exactSizeReader{r: req.Body, want: req.Size}
	stream := io.MultiReader(bytes.NewReader(prefix), exactBody, bytes.NewReader(suffix))
	totalLen := int64(len(prefix)) + req.Size + int64(len(suffix))

	uploadReq, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadU.String(), stream)
	if err != nil {
		return File{}, errors.New("canvasauth: failed to construct storage upload request")
	}
	uploadReq.ContentLength = totalLen
	uploadReq.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	uploadReq.Header.Set("User-Agent", c.userAgent)

	storageResp, err := c.storageHTTPClient().Do(uploadReq)
	if err != nil {
		return File{}, fmt.Errorf("canvasauth: storage upload failed: %w", sanitizeTransportErr(err))
	}
	storageStatus := storageResp.StatusCode
	storageLoc := strings.TrimSpace(storageResp.Header.Get("Location"))
	storageReqID := requestIDFromHeader(storageResp.Header)
	storageRaw, _, storageReadErr := readBoundedJSONWithLimit(storageResp.Body, c.maxResponseBytes)
	_ = storageResp.Body.Close()

	// Step 3: Finalize upload.
	if storageStatus >= 300 && storageStatus < 400 {
		if storageLoc == "" {
			return File{}, errors.New("canvasauth: upload redirect missing Location header")
		}
		return c.confirmUploadOnCanvas(ctx, snap, canvasBaseU, uploadU, storageLoc)
	}

	if storageStatus == http.StatusCreated || storageStatus == http.StatusOK {
		if storageReadErr == nil && len(storageRaw) > 0 {
			var f File
			if json.Unmarshal(storageRaw, &f) == nil && f.ID > 0 {
				return f, nil
			}
		}
		if storageLoc != "" {
			return c.confirmUploadOnCanvas(ctx, snap, canvasBaseU, uploadU, storageLoc)
		}
		return File{}, errors.New("canvasauth: upload succeeded without file metadata or confirmation Location")
	}

	return File{}, &APIError{
		Method:    http.MethodPost,
		Path:      "/files/upload",
		Status:    storageStatus,
		RequestID: storageReqID,
		Message:   http.StatusText(storageStatus),
	}
}

func (c *Client) confirmUploadOnCanvas(ctx context.Context, snap AuthSnapshot, canvasBaseU, uploadU *url.URL, rawLoc string) (File, error) {
	ref, err := url.Parse(rawLoc)
	if err != nil || ref.User != nil {
		return File{}, errors.New("canvasauth: malformed upload confirmation Location")
	}
	if hasUnsafePathSegments(ref.EscapedPath()) {
		return File{}, errors.New("canvasauth: upload confirmation Location contains unsafe path segments")
	}
	confirmU := uploadU.ResolveReference(ref)
	confirmU.Fragment = ""
	if _, err := parseAbsoluteURL(confirmU.String(), c.allowInsecure); err != nil {
		return File{}, errors.New("canvasauth: invalid upload confirmation URL")
	}
	if !sameOriginURL(confirmU, canvasBaseU) {
		return File{}, errors.New("canvasauth: cross-origin upload confirmation Location rejected")
	}
	if hasUnsafePathSegments(confirmU.EscapedPath()) {
		return File{}, errors.New("canvasauth: upload confirmation URL contains unsafe path segments")
	}

	// Canvas upload confirmation endpoint uses authenticated GET on the Canvas origin.
	resp, err := c.doCanvasURL(ctx, http.MethodGet, confirmU.String(), "/files/confirm", snap, "", nil, true, false)
	if err != nil {
		return File{}, err
	}
	raw, _, readErr := c.readBoundedJSON(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return File{}, readErr
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil || f.ID <= 0 {
		return File{}, errors.New("canvasauth: failed to decode confirmed file metadata")
	}
	return f, nil
}

func buildMultipartEnvelope(boundary string, params []paramPair, fileParam, filename, contentType string) (prefix, suffix []byte, err error) {
	var pre bytes.Buffer
	mw := multipart.NewWriter(&pre)
	if err := mw.SetBoundary(boundary); err != nil {
		return nil, nil, err
	}
	for _, kv := range params {
		if strings.ContainsAny(kv.Key, "\r\n") {
			return nil, nil, errors.New("canvasauth: upload_params key contains invalid characters")
		}
		if err := mw.WriteField(kv.Key, kv.Value); err != nil {
			return nil, nil, err
		}
	}

	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, escapeQuotes(fileParam), escapeQuotes(filename)))
	h.Set("Content-Type", contentType)
	if _, err := mw.CreatePart(h); err != nil {
		return nil, nil, err
	}

	prefix = append([]byte(nil), pre.Bytes()...)
	suffix = []byte("\r\n--" + boundary + "--\r\n")
	return prefix, suffix, nil
}

func escapeQuotes(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

func randomBoundary() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "canvasauth-" + hex.EncodeToString(b[:]), nil
}

// exactSizeReader ensures the upload stream yields exactly want bytes so truncated or
// oversized caller readers fail cleanly instead of hanging or corrupting multipart framing.
type exactSizeReader struct {
	r    io.Reader
	want int64
	read int64
}

func (e *exactSizeReader) Read(p []byte) (int, error) {
	rem := e.want - e.read
	if rem == 0 {
		// Probe 1 byte to detect callers supplying more data than declared Size.
		var extra [1]byte
		n, err := e.r.Read(extra[:])
		if n > 0 {
			return 0, errors.New("canvasauth: upload body exceeded declared Size")
		}
		if err == nil || errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, err
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := e.r.Read(p)
	e.read += int64(n)
	if errors.Is(err, io.EOF) && e.read < e.want {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

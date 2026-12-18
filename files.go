package canvasauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxDownloadRedirects = 10
	maxUploadInitBytes   = 1 << 20 // 1 MiB cap for upload initiation JSON
	maxZeroLengthReads   = 32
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

// buildStorageHTTPClient builds a strictly separate, cookie-free, credential-free HTTP client
// for external storage origins (S3 / CDN). It NEVER inherits ClientConfig.HTTPClient's Transport
// (which may wrap OAuth credentials), disables environment proxies when enforcing public IPs,
// and blocks private/loopback/link-local IPs at dial time unless allowPrivate is true.
func buildStorageHTTPClient(supplied *http.Client, allowPrivate bool) (*http.Client, error) {
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	newHardenedTransport := func(base *http.Transport) (*http.Transport, error) {
		if base != nil && !allowPrivate {
			if base.DialTLSContext != nil || base.DialTLS != nil {
				return nil, errors.New("canvasauth: custom StorageHTTPClient DialTLS cannot enforce public IP checks unless AllowPrivateStorage is enabled")
			}
			if len(base.TLSNextProto) > 0 {
				return nil, errors.New("canvasauth: custom StorageHTTPClient TLSNextProto cannot enforce public IP checks unless AllowPrivateStorage is enabled")
			}
		}
		var tlsCfg *tls.Config
		if base != nil && base.TLSClientConfig != nil {
			tlsCfg = base.TLSClientConfig.Clone()
		}
		tr := &http.Transport{
			TLSClientConfig:       tlsCfg,
			MaxIdleConns:          32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
		if !allowPrivate {
			// Build a fresh HTTP/1.1 transport with no Proxy, DialTLS, or TLSNextProto callbacks
			// and ALPN/Protocols locked to http/1.1 so every HTTP and HTTPS connection MUST pass through safePublicDialContext.
			tr.TLSClientConfig = cloneTLSForHTTP1(tr.TLSClientConfig)
			tr.Protocols = http1OnlyProtocols()
			tr.Proxy = nil
			tr.ForceAttemptHTTP2 = false
			tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
			dialer := &net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}
			tr.DialContext = safePublicDialContext(dialer)
		} else if base != nil {
			return base.Clone(), nil
		}
		return tr, nil
	}

	if supplied == nil {
		tr, err := newHardenedTransport(nil)
		if err != nil {
			return nil, err
		}
		return &http.Client{
			Transport:     tr,
			Timeout:       5 * time.Minute,
			CheckRedirect: noRedirect,
		}, nil
	}

	cp := *supplied
	cp.Jar = nil
	cp.CheckRedirect = noRedirect
	if allowPrivate {
		return &cp, nil
	}
	switch tr := cp.Transport.(type) {
	case nil:
		ht, err := newHardenedTransport(nil)
		if err != nil {
			return nil, err
		}
		cp.Transport = ht
	case *http.Transport:
		ht, err := newHardenedTransport(tr)
		if err != nil {
			return nil, err
		}
		cp.Transport = ht
	default:
		return nil, errors.New("canvasauth: custom StorageHTTPClient.Transport cannot enforce dial-time public IP checks unless AllowPrivateStorage is enabled")
	}
	return &cp, nil
}

func safePublicDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, errors.New("canvasauth: invalid storage dial address")
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !isPublicAddr(ip) {
				return nil, errors.New("canvasauth: storage destination resolves to non-public IP address")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("canvasauth: storage host DNS lookup failed")
		}
		var allowed []netip.Addr
		for _, ipAddr := range ips {
			parsed, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok || !isPublicAddr(parsed) {
				return nil, errors.New("canvasauth: storage destination resolves to non-public IP address")
			}
			allowed = append(allowed, parsed.Unmap())
		}
		var lastErr error
		for _, ip := range allowed {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, sanitizeTransportErr(lastErr)
	}
}

func isPublicAddr(addr netip.Addr) bool {
	ip := addr.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	// Block CGNAT 100.64.0.0/10 and benchmark/reserved ranges.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		if b[0] == 0 || b[0] >= 240 {
			return false
		}
	}
	return true
}

func validateExternalStorageURL(u *url.URL, allowPrivate bool) error {
	if u == nil || !isASCIIHost(u.Host) {
		return errors.New("canvasauth: invalid storage URL host")
	}
	if allowPrivate {
		return nil
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(asciiLower(host), ".localhost") {
		return errors.New("canvasauth: non-public storage destination rejected")
	}
	if ip, err := netip.ParseAddr(host); err == nil && !isPublicAddr(ip) {
		return errors.New("canvasauth: non-public storage destination rejected")
	}
	return nil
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
			if normErr != nil {
				return nil, errors.New("canvasauth: session origin changed during token refresh")
			}
			newSnap.BaseURL = newOrigin
			if !sameAccountOrigin(snap, newSnap) {
				return nil, errors.New("canvasauth: session origin or account changed during token refresh")
			}
			if newSnap.AccessToken == "" {
				return nil, ErrNotLoggedIn
			}
			snap = newSnap
			token = newSnap.AccessToken
			continue
		}
		return resp, nil
	}
	return nil, errors.New("canvasauth: exhausted download attempts")
}

// fileMetadataRaw distinguishes an explicit "size": 0 from an omitted size field.
type fileMetadataRaw struct {
	File
	ExplicitSize *int64 `json:"size"`
}

// DownloadFile fetches file metadata from Canvas and streams the full file contents into dst.
// Canvas credentials are never forwarded to redirected external storage origins (S3 / CDN),
// and the downloaded byte count is verified against Canvas metadata whenever size is reported
// (including explicit zero-byte files).
func (c *Client) DownloadFile(ctx context.Context, fileID int64, dst io.Writer) (DownloadMeta, error) {
	if dst == nil {
		return DownloadMeta{}, errors.New("canvasauth: destination writer is required")
	}
	snap, err := c.acquireSnapshot(ctx)
	if err != nil {
		return DownloadMeta{}, err
	}
	f, err := c.getFileMetaPinned(ctx, fileID, &snap)
	if err != nil {
		return DownloadMeta{}, err
	}

	targetURL := strings.TrimSpace(f.URL)
	if targetURL == "" {
		targetURL = fmt.Sprintf("%s/files/%d/download?download_frd=1", snap.BaseURL, fileID)
	}

	meta, err := c.downloadURLPinned(ctx, targetURL, dst, &snap)
	if err != nil {
		return meta, err
	}
	if f.ExplicitSize != nil && *f.ExplicitSize >= 0 && meta.BytesWritten != *f.ExplicitSize {
		return meta, fmt.Errorf("canvasauth: incomplete download: wrote %d bytes, expected %d", meta.BytesWritten, *f.ExplicitSize)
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

func (c *Client) getFileMetaPinned(ctx context.Context, fileID int64, pinned *AuthSnapshot) (fileMetadataRaw, error) {
	if fileID <= 0 {
		return fileMetadataRaw{}, errors.New("canvasauth: fileID must be positive")
	}
	snap, err := c.acquireSnapshotMatching(ctx, pinned)
	if err != nil {
		return fileMetadataRaw{}, err
	}
	path := fmt.Sprintf("/api/v1/files/%d", fileID)
	fullURL, cleanPath, err := buildAPIURL(snap.BaseURL, path, nil)
	if err != nil {
		return fileMetadataRaw{}, err
	}
	resp, err := c.doCanvasURL(ctx, http.MethodGet, fullURL, cleanPath, snap, "", nil, true, false)
	if err != nil {
		return fileMetadataRaw{}, err
	}
	raw, _, readErr := c.readBoundedJSON(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return fileMetadataRaw{}, readErr
	}
	var f fileMetadataRaw
	if err := json.Unmarshal(raw, &f); err != nil {
		return fileMetadataRaw{}, errors.New("canvasauth: failed to decode file metadata")
	}
	return f, nil
}

// DownloadURL streams a Canvas or Canvas-signed storage URL into dst.
// Redirects are validated hop-by-hop: HTTPS downgrades, non-public external storage destinations,
// and login redirects are rejected; non-200 responses (including 206 Partial Content) are rejected;
// and once a hop leaves the Canvas origin onto external storage, Canvas credentials are never
// attached on that hop or any subsequent hop.
func (c *Client) DownloadURL(ctx context.Context, rawURL string, dst io.Writer) (DownloadMeta, error) {
	return c.downloadURLPinned(ctx, rawURL, dst, nil)
}

func (c *Client) downloadURLPinned(ctx context.Context, rawURL string, dst io.Writer, pinned *AuthSnapshot) (DownloadMeta, error) {
	if dst == nil {
		return DownloadMeta{}, errors.New("canvasauth: destination writer is required")
	}
	curU, err := parseAbsoluteURL(rawURL, c.allowInsecure)
	if err != nil {
		return DownloadMeta{}, errors.New("canvasauth: invalid download URL")
	}

	snap, err := c.acquireSnapshotMatching(ctx, pinned)
	if err != nil {
		return DownloadMeta{}, err
	}
	canvasBaseU, err := parseAbsoluteURL(snap.BaseURL, c.allowInsecure)
	if err != nil {
		return DownloadMeta{}, err
	}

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
			if err := validateExternalStorageURL(curU, c.allowPrivateStorage); err != nil {
				return DownloadMeta{}, err
			}
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, curU.String(), nil)
			if reqErr != nil {
				return DownloadMeta{}, errors.New("canvasauth: failed to build storage download request")
			}
			req.Header.Set("User-Agent", c.userAgent)
			resp, err = c.storageClient.Do(req)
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
			if asciiLower(curU.Scheme) == "https" && asciiLower(nextU.Scheme) != "https" {
				return DownloadMeta{}, errors.New("canvasauth: download redirect HTTPS downgrade rejected")
			}
			curU = nextU
			continue
		}

		// Require full 200 OK (reject 206 Partial Content or other non-200 status).
		if resp.StatusCode != http.StatusOK {
			apiErr := newFixedAPIError(http.MethodGet, "/files/download", resp)
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
			_ = resp.Body.Close()
			return DownloadMeta{}, apiErr
		}

		expectedLen := resp.ContentLength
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
		if expectedLen >= 0 && n != expectedLen {
			return meta, fmt.Errorf("canvasauth: incomplete download stream: wrote %d bytes, expected %d", n, expectedLen)
		}
		return meta, nil
	}

	return DownloadMeta{}, errors.New("canvasauth: download exceeded redirect limit")
}

// acquireSnapshotMatching obtains a session snapshot and enforces that both the Canvas origin
// and the authenticated account identity match pinned (when non-nil).
func (c *Client) acquireSnapshotMatching(ctx context.Context, pinned *AuthSnapshot) (AuthSnapshot, error) {
	snap, err := c.acquireSnapshot(ctx)
	if err != nil {
		return AuthSnapshot{}, err
	}
	if pinned != nil && !sameSessionIdentity(*pinned, snap) {
		return AuthSnapshot{}, errors.New("canvasauth: session origin or account changed mid-operation")
	}
	return snap, nil
}

func sameAccountOrigin(a, b AuthSnapshot) bool {
	if a.BaseURL != b.BaseURL || a.ClientID != b.ClientID {
		return false
	}
	if a.UserID != 0 && b.UserID != 0 {
		return a.UserID == b.UserID
	}
	// If either side has UserID == 0 (e.g. EnvStore without UserID, or learning UserID on refresh),
	// require matching non-empty GrantID (stable across refresh_token rotation).
	return a.GrantID != "" && a.GrantID == b.GrantID
}

func sameSessionIdentity(a, b AuthSnapshot) bool {
	if a.BaseURL != b.BaseURL || a.ClientID != b.ClientID {
		return false
	}
	if a.UserID != 0 && b.UserID != 0 {
		return a.UserID == b.UserID
	}
	if a.GrantID != "" && a.GrantID == b.GrantID {
		return true
	}
	// Fallback when neither UserID nor GrantID is set: require identical bearer token.
	return a.UserID == b.UserID && a.AccessToken != "" && a.AccessToken == b.AccessToken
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

type wroteOutcome struct {
	err error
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
//  3. Finalize on the Canvas origin (non-replayable POST to create_success on 3xx Location,
//     or decode File / GET file metadata Location on 201/200).
func (c *Client) Upload(ctx context.Context, req UploadRequest) (File, error) {
	return c.uploadPinned(ctx, req, nil)
}

func (c *Client) uploadPinned(ctx context.Context, req UploadRequest, pinned *AuthSnapshot) (File, error) {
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
	snap, err := c.acquireSnapshotMatching(ctx, pinned)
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
	if !sameOriginURL(uploadU, canvasBaseU) {
		if err := validateExternalStorageURL(uploadU, c.allowPrivateStorage); err != nil {
			return File{}, err
		}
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
	suffixReader := &trackedBytesReader{r: bytes.NewReader(suffix)}
	stream := io.MultiReader(bytes.NewReader(prefix), exactBody, suffixReader)
	totalLen := int64(len(prefix)) + req.Size + int64(len(suffix))

	// Track wire-level request-write completion via one atomic wroteOutcome pointer so
	// early HTTP/2 responses cannot race with split flags or mask interrupted writes.
	var wrote atomic.Pointer[wroteOutcome]
	traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			wrote.Store(&wroteOutcome{err: info.Err})
		},
	})

	uploadReq, err := http.NewRequestWithContext(traceCtx, http.MethodPost, uploadU.String(), stream)
	if err != nil {
		return File{}, errors.New("canvasauth: failed to construct storage upload request")
	}
	uploadReq.ContentLength = totalLen
	uploadReq.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	uploadReq.Header.Set("User-Agent", c.userAgent)

	storageResp, err := c.storageClient.Do(uploadReq)
	if err != nil {
		if readerErr := exactBody.loadErr(); readerErr != nil {
			return File{}, readerErr
		}
		return File{}, fmt.Errorf("canvasauth: storage upload failed: %w", sanitizeTransportErr(err))
	}
	storageStatus := storageResp.StatusCode
	storageLoc := strings.TrimSpace(storageResp.Header.Get("Location"))
	storageReqID := requestIDFromHeader(storageResp.Header)
	storageRaw, _, storageReadErr := readBoundedJSONWithLimit(storageResp.Body, c.maxResponseBytes)
	_ = storageResp.Body.Close()

	// Surface storage HTTP error responses (4xx/5xx) before checking stream completion
	// so early rejections (e.g. 413 Payload Too Large, 403 Forbidden) preserve their HTTP status.
	if storageStatus < 200 || storageStatus >= 400 {
		return File{}, &APIError{
			Method:    http.MethodPost,
			Path:      "/files/upload",
			Status:    storageStatus,
			RequestID: storageReqID,
			Message:   http.StatusText(storageStatus),
		}
	}

	// Verify the entire upload body + closing multipart boundary reached EOF AND finished writing on the wire
	// before accepting 2xx or confirming 3xx (prevents early HTTP/2 201 from masking truncated uploads).
	if err := exactBody.verifyComplete(); err != nil {
		return File{}, err
	}
	if !suffixReader.completed.Load() {
		return File{}, errors.New("canvasauth: upload terminated before multipart framing completed")
	}
	outcome := wrote.Load()
	if outcome != nil && outcome.err != nil {
		return File{}, fmt.Errorf("canvasauth: storage upload write interrupted: %w", sanitizeTransportErr(outcome.err))
	}
	if (c.storageClient.Transport == nil || isStdlibTransport(c.storageClient.Transport)) && outcome == nil {
		return File{}, errors.New("canvasauth: storage server responded before upload write completed")
	}

	// Step 3: Finalize upload.
	if storageStatus >= 300 && storageStatus < 400 {
		if storageLoc == "" {
			return File{}, errors.New("canvasauth: upload redirect missing Location header")
		}
		// S3/storage 3xx redirects to Canvas create_success: restrict strictly to create_success
		// and send a non-replayable POST so neither HTTP/1.1 nor HTTP/2 can retry it.
		return c.confirmUploadOnCanvas(ctx, snap, canvasBaseU, uploadU, storageLoc, http.MethodPost)
	}

	if storageStatus == http.StatusCreated || storageStatus == http.StatusOK {
		if storageReadErr == nil && len(storageRaw) > 0 {
			var f File
			if json.Unmarshal(storageRaw, &f) == nil && f.ID > 0 {
				return f, nil
			}
		}
		if storageLoc != "" {
			// Per Canvas file_uploads docs, 201 Created Location returns the finalized file metadata via GET.
			return c.confirmUploadOnCanvas(ctx, snap, canvasBaseU, uploadU, storageLoc, http.MethodGet)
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

func isStdlibTransport(rt http.RoundTripper) bool {
	_, ok := rt.(*http.Transport)
	return ok
}

// isCanvasCreateSuccessPath validates Canvas's file finalization route:
// /api/v1/files/<id>/create_success or /files/<id>/create_success.
func isCanvasCreateSuccessPath(p string) bool {
	trimmed := strings.TrimPrefix(p, "/api/v1")
	rest, ok := strings.CutPrefix(trimmed, "/files/")
	if !ok {
		return false
	}
	idStr, ok := strings.CutSuffix(rest, "/create_success")
	if !ok || idStr == "" {
		return false
	}
	return isAllDigits(idStr)
}

// isCanvasFileMetadataPath validates Canvas's file metadata or create_success route for 201 GET fallback.
func isCanvasFileMetadataPath(p string) bool {
	if isCanvasCreateSuccessPath(p) {
		return true
	}
	trimmed := strings.TrimPrefix(p, "/api/v1")
	idStr, ok := strings.CutPrefix(trimmed, "/files/")
	return ok && isAllDigits(idStr)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// emptyNonReplayableBody is a non-http.NoBody empty ReadCloser with GetBody == nil so
// neither Go's HTTP/1.1 transport nor Go 1.24's HTTP/2 transport considers the POST replayable.
type emptyNonReplayableBody struct{}

func (emptyNonReplayableBody) Read([]byte) (int, error) { return 0, io.EOF }
func (emptyNonReplayableBody) Close() error             { return nil }

func (c *Client) confirmUploadOnCanvas(ctx context.Context, snap AuthSnapshot, canvasBaseU, uploadU *url.URL, rawLoc, method string) (File, error) {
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

	if method == http.MethodPost {
		if !isCanvasCreateSuccessPath(confirmU.Path) {
			return File{}, errors.New("canvasauth: upload confirmation Location is not a Canvas create_success route")
		}
	} else if !isCanvasFileMetadataPath(confirmU.Path) {
		return File{}, errors.New("canvasauth: upload metadata Location is not a Canvas file route")
	}

	var body io.Reader
	if method == http.MethodPost {
		body = emptyNonReplayableBody{}
	}
	req, err := http.NewRequestWithContext(ctx, method, confirmU.String(), body)
	if err != nil {
		return File{}, errors.New("canvasauth: failed to construct upload confirmation request")
	}
	if method == http.MethodPost {
		req.GetBody = nil
	}
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+snap.AccessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Connection", "close")

	resp, err := c.oneShotCanvasHTTPClient().Do(req)
	if err != nil {
		return File{}, fmt.Errorf("canvasauth: upload confirmation failed: %w", sanitizeTransportErr(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
		if looksLikeLoginRedirect(loc) {
			return File{}, &AuthError{
				Op:          "upload_confirm",
				StatusCode:  resp.StatusCode,
				Description: "upload confirmation redirected to login",
				Err:         ErrReauthRequired,
			}
		}
		return File{}, newFixedAPIError(method, "/files/confirm", resp)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiagnosticBodyBytes))
		return File{}, newFixedAPIError(method, "/files/confirm", resp)
	}

	raw, _, readErr := c.readBoundedJSON(resp.Body)
	if readErr != nil {
		return File{}, readErr
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil || f.ID <= 0 {
		return File{}, errors.New("canvasauth: failed to decode confirmed file metadata")
	}
	return f, nil
}

// oneShotCanvasHTTPClient disables keep-alives and HTTP/2 (including ALPN NextProtos) on
// cloned *http.Transport so Go never negotiates h2 while sending HTTP/1.1 or replays on a pooled socket.
func (c *Client) oneShotCanvasHTTPClient() *http.Client {
	cp := *c.httpClient
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	switch tr := cp.Transport.(type) {
	case nil:
		if def, ok := http.DefaultTransport.(*http.Transport); ok {
			cl := def.Clone()
			cl.DisableKeepAlives = true
			cl.ForceAttemptHTTP2 = false
			cl.Protocols = http1OnlyProtocols()
			cl.TLSClientConfig = cloneTLSForHTTP1(cl.TLSClientConfig)
			cl.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
			cp.Transport = cl
		}
	case *http.Transport:
		cl := tr.Clone()
		cl.DisableKeepAlives = true
		cl.ForceAttemptHTTP2 = false
		cl.Protocols = http1OnlyProtocols()
		cl.TLSClientConfig = cloneTLSForHTTP1(cl.TLSClientConfig)
		cl.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
		cp.Transport = cl
	}
	return &cp
}

func http1OnlyProtocols() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return p
}

func cloneTLSForHTTP1(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.NextProtos = []string{"http/1.1"}
	return cfg
}

func buildMultipartEnvelope(boundary string, params []paramPair, fileParam, filename, contentType string) (prefix, suffix []byte, err error) {
	if strings.ContainsAny(fileParam, "\r\n\"\\") || fileParam == "" {
		return nil, nil, errors.New("canvasauth: file_param contains invalid characters")
	}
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
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, escapeQuotes(fileParam), escapeQuotes(filename)))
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

// exactSizeReader ensures the upload stream yields exactly want bytes followed by real EOF.
// All shared state is lock-free atomic so Upload never blocks waiting on a stalled caller Read after cancel.
type exactSizeReader struct {
	r      io.Reader
	want   int64
	read   atomic.Int64
	sawEOF atomic.Bool
	err    atomic.Pointer[error]
}

func (e *exactSizeReader) storeErr(err error) {
	if err != nil {
		e.err.CompareAndSwap(nil, &err)
	}
}

func (e *exactSizeReader) Read(p []byte) (int, error) {
	rem := e.want - e.read.Load()
	if rem == 0 {
		var extra [1]byte
		for range maxZeroLengthReads {
			n, err := e.r.Read(extra[:])
			if n > 0 {
				ex := errors.New("canvasauth: upload body exceeded declared Size")
				e.storeErr(ex)
				return 0, ex
			}
			if errors.Is(err, io.EOF) {
				e.sawEOF.Store(true)
				return 0, io.EOF
			}
			if err != nil {
				e.storeErr(err)
				return 0, err
			}
		}
		ex := errors.New("canvasauth: upload reader returned repeated empty reads without EOF")
		e.storeErr(ex)
		return 0, ex
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := e.r.Read(p)
	cur := e.read.Add(int64(n))
	if errors.Is(err, io.EOF) {
		if cur < e.want {
			e.storeErr(io.ErrUnexpectedEOF)
			return n, io.ErrUnexpectedEOF
		}
		e.sawEOF.Store(true)
		return n, io.EOF
	}
	if err != nil {
		e.storeErr(err)
	}
	return n, err
}

func (e *exactSizeReader) loadErr() error {
	if ptr := e.err.Load(); ptr != nil {
		return *ptr
	}
	return nil
}

func (e *exactSizeReader) verifyComplete() error {
	if err := e.loadErr(); err != nil {
		return err
	}
	if e.read.Load() != e.want {
		return io.ErrUnexpectedEOF
	}
	if !e.sawEOF.Load() {
		return errors.New("canvasauth: upload body did not reach EOF before response")
	}
	return nil
}

type trackedBytesReader struct {
	r         *bytes.Reader
	completed atomic.Bool
}

func (t *trackedBytesReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if errors.Is(err, io.EOF) {
		t.completed.Store(true)
	}
	return n, err
}

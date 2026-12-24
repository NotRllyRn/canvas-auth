package canvasauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newFileTestCookieJar(t *testing.T, baseURL string, cookie *http.Cookie) *cookiejar.Jar {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(u, []*http.Cookie{cookie})
	return jar
}

func checkFileTestCanvasCookie(t *testing.T, r *http.Request) {
	t.Helper()
	if got := r.Header.Get("Cookie"); got != "canvas_session=canvas-cookie" {
		t.Errorf("Canvas request to %s missing the expected session cookie", r.URL.Path)
	}
}

func checkFileTestStorageHeaders(t *testing.T, r *http.Request) {
	t.Helper()
	for _, name := range []string{"Authorization", "Cookie", "Referer"} {
		if values := r.Header.Values(name); len(values) != 0 {
			t.Errorf("credential-free request %s contained %s", r.URL.Path, name)
		}
	}
}

func newDualServerTestClient(t *testing.T, canvasSrv, storageSrv *httptest.Server) *Client {
	t.Helper()
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: NewMemoryStore(Session{
			BaseURL:      canvasSrv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Token: Token{
				AccessToken:  "canvas-bearer-secret",
				RefreshToken: "ref-1",
				Expiry:       now.Add(time.Hour),
			},
		}),
		OAuth: &OAuthClient{HTTPClient: canvasSrv.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	canvasTransport := canvasSrv.Client().Transport.(*http.Transport).Clone()
	t.Cleanup(canvasTransport.CloseIdleConnections)
	var dialer net.Dialer
	canvasTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch "https://" + addr {
		case canvasSrv.URL:
		case storageSrv.URL:
			t.Errorf("Canvas transport dialed storage %s", addr)
		default:
			return nil, errors.New("unexpected Canvas test request origin")
		}
		return dialer.DialContext(ctx, network, addr)
	}
	// TLS servers have distinct origins on one host, so cookies can cross their ports.
	canvasHC := &http.Client{
		Jar:       newFileTestCookieJar(t, canvasSrv.URL, &http.Cookie{Name: "canvas_session", Value: "canvas-cookie", Path: "/", Secure: true}),
		Transport: canvasTransport,
	}
	storageHC := &http.Client{
		Jar: newFileTestCookieJar(t, storageSrv.URL, &http.Cookie{Name: "storage_session", Value: "storage-cookie", Path: "/", Secure: true}),
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Scheme + "://" + req.URL.Host {
			case storageSrv.URL:
				return storageSrv.Client().Transport.RoundTrip(req)
			case canvasSrv.URL:
				return canvasSrv.Client().Transport.RoundTrip(req)
			default:
				return nil, errors.New("unexpected storage test request origin")
			}
		}),
	}
	c, err := NewClient(ClientConfig{
		TokenSource:         ts,
		HTTPClient:          canvasHC,
		StorageHTTPClient:   storageHC,
		AllowPrivateStorage: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestDownloadIsolationPartial206SizeCheckSSRFAndBounceProtection(t *testing.T) {
	t.Parallel()

	var canvasSrv *httptest.Server
	var metadataHits, redirectHits, storageHits atomic.Int32

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storageHits.Add(1)
		checkFileTestStorageHeaders(t, r)
		switch r.URL.Path {
		case "/signed/handout.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><body>Syllabus</body></html>"))
		case "/signed/partial206":
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("abc"))
		case "/signed/short200":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("abc")) // metadata expects 10 bytes
		case "/signed/chunked":
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("abc"))
		case "/signed/bounce-back":
			http.Redirect(w, r, canvasSrv.URL+"/api/v1/bounce-target", http.StatusFound)
		case "/signed/downgrade":
			http.Redirect(w, r, "http://insecure.example.com/file.pdf", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer storageSrv.Close()

	canvasSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/files/55":
			if r.Header.Get("Authorization") != "Bearer canvas-bearer-secret" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
				http.Error(w, `{}`, http.StatusUnauthorized)
				return
			}
			checkFileTestCanvasCookie(t, r)
			metadataHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           55,
				"display_name": "handout.html",
				"content-type": "text/html",
				"size":         len("<html><body>Syllabus</body></html>"),
				"url":          canvasSrv.URL + "/files/55/download?download_frd=1",
			})
		case "/api/v1/files/56":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           56,
				"display_name": "short.bin",
				"size":         10,
				"url":          storageSrv.URL + "/signed/short200",
			})
		case "/api/v1/files/57":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           57,
				"display_name": "empty.bin",
				"size":         0,
				"url":          storageSrv.URL + "/signed/short200",
			})
		case "/api/v1/files/58":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":   58,
				"size": 2,
				"url":  storageSrv.URL + "/signed/chunked",
			})
		case "/files/55/download", "/files/59/download":
			if r.Header.Get("Authorization") != "Bearer canvas-bearer-secret" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
				http.Error(w, `{}`, http.StatusUnauthorized)
				return
			}
			checkFileTestCanvasCookie(t, r)
			if r.URL.Path == "/files/59/download" {
				http.Redirect(w, r, storageSrv.URL+"/signed/bounce-back", http.StatusFound)
				return
			}
			redirectHits.Add(1)
			http.Redirect(w, r, storageSrv.URL+"/signed/handout.html?sig=SECRET_SIG", http.StatusFound)
		case "/api/v1/bounce-target":
			checkFileTestStorageHeaders(t, r)
			_, _ = w.Write([]byte("ok"))
		case "/files/99/download":
			http.Redirect(w, r, "https://sso.example.edu/login/saml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	client := newDualServerTestClient(t, canvasSrv, storageSrv)

	// 1) Full download via Canvas redirect -> external storage HTML handout succeeds with zero leaked credentials.
	var buf bytes.Buffer
	meta, err := client.DownloadFile(context.Background(), 55, &buf)
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if meta.FileID != 55 || meta.Filename != "handout.html" || buf.String() != "<html><body>Syllabus</body></html>" {
		t.Fatalf("unexpected download: meta=%+v body=%q", meta, buf.String())
	}

	// 2) 206 Partial Content MUST be rejected.
	buf.Reset()
	if _, err := client.DownloadURL(context.Background(), storageSrv.URL+"/signed/partial206", &buf); err == nil {
		t.Fatal("expected 206 Partial Content to be rejected")
	}

	// 3) Reject downloads that differ from the metadata size.
	buf.Reset()
	if _, err := client.DownloadFile(context.Background(), 56, &buf); err == nil {
		t.Fatal("expected incomplete download vs metadata size to fail")
	}
	for _, tc := range []struct {
		name string
		id   int64
		size int
	}{
		{"explicit zero size", 57, 0},
		{"chunked overrun", 58, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst bytes.Buffer
			if _, err := client.DownloadFile(context.Background(), tc.id, &dst); err == nil {
				t.Error("expected oversized download to fail")
			}
			if dst.Len() > tc.size {
				t.Errorf("writer received %d bytes, expected at most %d", dst.Len(), tc.size)
			}
		})
	}

	// 4) Both Canvas-origin and storage-origin downloads can bounce back without credentials.
	for _, startURL := range []string{canvasSrv.URL + "/files/59/download", storageSrv.URL + "/signed/bounce-back"} {
		buf.Reset()
		if _, err := client.DownloadURL(context.Background(), startURL, &buf); err != nil || buf.String() != "ok" {
			t.Fatalf("bounce download: body=%q err=%v", buf.String(), err)
		}
	}

	// 5) HTTPS -> HTTP downgrade rejected and signed URL not leaked.
	buf.Reset()
	if _, err := client.DownloadURL(context.Background(), storageSrv.URL+"/signed/downgrade?sig=SECRET_SIG", &buf); err == nil {
		t.Fatal("expected HTTPS downgrade rejection")
	} else if strings.Contains(err.Error(), "SECRET_SIG") {
		t.Fatalf("download error leaked signed URL: %v", err)
	}

	// 6) Login redirect returns ErrReauthRequired.
	buf.Reset()
	if _, err := client.DownloadURL(context.Background(), canvasSrv.URL+"/files/99/download", &buf); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expected ErrReauthRequired on login redirect, got %v", err)
	}

	// 7) Strict defaults block loopback storage after following the authenticated Canvas hops.
	strictConfig := ClientConfig{TokenSource: client.tokens, HTTPClient: client.httpClient}
	strictClient, err := NewClient(strictConfig)
	if err != nil {
		t.Fatalf("strict NewClient: %v", err)
	}
	checkPrivateBlocked := func(t *testing.T, c *Client) {
		t.Helper()
		metadataBefore, redirectBefore, storageBefore := metadataHits.Load(), redirectHits.Load(), storageHits.Load()
		var dst bytes.Buffer
		_, err := c.DownloadFile(context.Background(), 55, &dst)
		if err == nil || err.Error() != "canvasauth: non-public storage destination rejected" {
			t.Errorf("private download error = %v, want non-public storage destination rejection", err)
		}
		if metadataHits.Load() != metadataBefore+1 || redirectHits.Load() != redirectBefore+1 {
			t.Error("private download did not reach both authenticated Canvas hops")
		}
		if storageHits.Load() != storageBefore || dst.Len() != 0 {
			t.Error("private download reached storage or wrote bytes")
		}

		// Exercise the transport independently of the URL check, including name resolution.
		tr, ok := c.storageClient.Transport.(*http.Transport)
		if !ok || tr.DialContext == nil {
			t.Fatal("missing storage dial guard")
		}
		addr := storageSrv.Listener.Addr().String()
		_, port, _ := net.SplitHostPort(addr)
		for _, target := range []string{addr, net.JoinHostPort("localhost", port)} {
			conn, err := tr.DialContext(t.Context(), "tcp", target)
			if conn != nil {
				conn.Close()
			}
			if err == nil || err.Error() != "canvasauth: storage destination resolves to non-public IP address" {
				t.Errorf("expected dial guard to block %s, got %v", target, err)
			}
		}
	}
	t.Run("strict default storage client", func(t *testing.T) { checkPrivateBlocked(t, strictClient) })

	// 8) Opaque custom StorageHTTPClient.Transport rejected when AllowPrivateStorage=false;
	// supplied *http.Transport has env Proxy cleared and dial guard enforced.
	strictConfig.StorageHTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { return nil, nil })}
	if _, err := NewClient(strictConfig); err == nil {
		t.Fatal("expected opaque custom StorageHTTPClient.Transport to be rejected when AllowPrivateStorage=false")
	}
	strictConfig.StorageHTTPClient = &http.Client{Transport: storageSrv.Client().Transport.(*http.Transport).Clone()}
	hardenedSupplied, err := NewClient(strictConfig)
	if err != nil {
		t.Fatalf("hardened supplied NewClient: %v", err)
	}
	if tr, ok := hardenedSupplied.storageClient.Transport.(*http.Transport); !ok || tr.Proxy != nil || tr.DialTLSContext != nil || tr.DialTLS != nil {
		t.Fatal("expected supplied storage transport Proxy and DialTLS hooks to be cleared")
	}
	strictConfig.StorageHTTPClient = &http.Client{Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return nil, errors.New("custom") },
	}}
	if _, err := NewClient(strictConfig); err == nil {
		t.Fatal("expected custom DialTLSContext on StorageHTTPClient to be rejected when AllowPrivateStorage=false")
	}
	strictConfig.StorageHTTPClient = &http.Client{Transport: &http.Transport{
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{
			"h2": func(string, *tls.Conn) http.RoundTripper { return nil },
		},
	}}
	if _, err := NewClient(strictConfig); err == nil {
		t.Fatal("expected custom TLSNextProto on StorageHTTPClient to be rejected when AllowPrivateStorage=false")
	}
	t.Run("strict supplied storage client", func(t *testing.T) { checkPrivateBlocked(t, hardenedSupplied) })
}

func TestThreeStepUploadOrderEscapingEarly201ZeroReadAndNoConfirmReplay(t *testing.T) {
	t.Parallel()

	var canvasSrv *httptest.Server
	var receivedFieldOrder []string
	var receivedFileName string
	var receivedFileBytes []byte
	var receivedContentLength int64
	var confirmAttempts, arbRouteHits atomic.Int32
	var foreignRedirects, foreignConfirmHits atomic.Int32

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkFileTestStorageHeaders(t, r)
		if r.URL.Path == "/api/v1/files/777/create_success" {
			foreignConfirmHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "display_name": "foreign.txt"})
			return
		}
		receivedContentLength = r.ContentLength

		if r.URL.Path == "/upload-early-201" {
			// Immediately reply 201 without reading body — simulates early HTTP/2 201 on truncated body!
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 999, "display_name": "early.txt"})
			return
		}
		if r.URL.Path == "/upload-early-413" {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}

		receivedFieldOrder = nil
		receivedFileBytes = nil
		receivedFileName = ""

		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, "bad ct", http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				http.Error(w, "bad multipart", http.StatusBadRequest)
				return
			}
			data, _ := io.ReadAll(part)
			receivedFieldOrder = append(receivedFieldOrder, part.FormName())
			if part.FormName() == "file" {
				receivedFileName = part.FileName()
				receivedFileBytes = data
			}
		}

		switch r.URL.Path {
		case "/upload-302":
			http.Redirect(w, r, canvasSrv.URL+"/api/v1/files/777/create_success", http.StatusFound)
		case "/upload-302-401":
			http.Redirect(w, r, canvasSrv.URL+"/api/v1/files/401/create_success", http.StatusFound)
		case "/upload-302-arbitrary-route":
			http.Redirect(w, r, canvasSrv.URL+"/api/v1/courses/10/assignments/20/submissions", http.StatusFound)
		case "/upload-201":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 888, "display_name": "notes.txt"})
		case "/upload-201-location":
			w.Header().Set("Location", canvasSrv.URL+"/api/v1/files/889")
			w.WriteHeader(http.StatusCreated)
		case "/upload-evil-confirm":
			foreignRedirects.Add(1)
			http.Redirect(w, r, "/api/v1/files/777/create_success", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer storageSrv.Close()

	canvasSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer canvas-bearer-secret" {
			http.Error(w, `{}`, http.StatusUnauthorized)
			return
		}
		checkFileTestCanvasCookie(t, r)
		switch r.URL.Path {
		case "/api/v1/courses/10/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-302","file_param":"file","upload_params":{"z_first":"1","a_second":"2","key":"k3"}}`))
		case "/api/v1/courses/11/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-302-401","file_param":"file","upload_params":{"k":"v"}}`))
		case "/api/v1/courses/12/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-early-201","file_param":"file","upload_params":{"k":"v"}}`))
		case "/api/v1/courses/13/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-early-413","file_param":"file","upload_params":{"k":"v"}}`))
		case "/api/v1/courses/14/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-302-arbitrary-route","file_param":"file","upload_params":{"k":"v"}}`))
		case "/api/v1/courses/15/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-201-location","file_param":"file","upload_params":{"k":"v"}}`))
		case "/api/v1/files/777/create_success":
			if r.Method != http.MethodPost {
				http.Error(w, "confirm must be POST", http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "display_name": `hw"1.pdf`})
		case "/api/v1/files/889":
			if r.Method != http.MethodGet {
				http.Error(w, "201 Location fallback must be GET", http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 889, "display_name": "loc.txt"})
		case "/api/v1/files/401/create_success":
			confirmAttempts.Add(1)
			http.Error(w, `{}`, http.StatusUnauthorized)
		case "/api/v1/courses/10/assignments/20/submissions":
			arbRouteHits.Add(1)
			http.Error(w, `{}`, http.StatusOK)
		case "/api/v1/users/self/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-201","upload_params":{"k":"v"}}`))
		case "/api/v1/folders/9/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-evil-confirm","upload_params":{"k":"v"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	client := newDualServerTestClient(t, canvasSrv, storageSrv)

	// Branch A: 302 confirm + exact param order + quote in filename NOT double-escaped + zero storage auth.
	payload := []byte("PDF-BYTES-12345")
	initPath, _ := CourseFilesUploadPath(10)
	f, err := client.Upload(context.Background(), UploadRequest{
		InitPath:    initPath,
		Name:        `hw"1.pdf`,
		ContentType: "application/pdf",
		Size:        int64(len(payload)),
		Body:        bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("Upload (302 branch): %v", err)
	}
	if f.ID != 777 || receivedFileName != `hw"1.pdf` {
		t.Fatalf("unexpected confirmed file or escaped filename: f=%+v gotName=%q", f, receivedFileName)
	}
	if receivedContentLength <= 0 {
		t.Fatalf("expected explicit positive Content-Length, got %d", receivedContentLength)
	}
	wantOrder := []string{"z_first", "a_second", "key", "file"}
	if strings.Join(receivedFieldOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("multipart field order = %v, want %v", receivedFieldOrder, wantOrder)
	}
	if !bytes.Equal(receivedFileBytes, payload) {
		t.Fatalf("uploaded file bytes = %q, want %q", receivedFileBytes, payload)
	}

	// Branch B: 201 Created direct file JSON response.
	f2, err := client.Upload(context.Background(), UploadRequest{
		InitPath: SelfFilesUploadPath(),
		Name:     "notes.txt",
		Size:     5,
		Body:     strings.NewReader("hello"),
	})
	if err != nil || f2.ID != 888 {
		t.Fatalf("Upload (201 branch): f=%+v err=%v", f2, err)
	}

	// Branch B2: 201 Created with Location uses GET to canonical /api/v1/files/<id>.
	loc201Path, _ := CourseFilesUploadPath(15)
	f2Loc, err := client.Upload(context.Background(), UploadRequest{
		InitPath: loc201Path,
		Name:     "loc.txt",
		Size:     3,
		Body:     strings.NewReader("abc"),
	})
	if err != nil || f2Loc.ID != 889 {
		t.Fatalf("Upload (201 Location GET branch): f=%+v err=%v", f2Loc, err)
	}

	// Branch C: Cross-origin confirmation redirect AND arbitrary same-origin non-create_success routes rejected.
	badPath, _ := FolderFilesUploadPath(9)
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: badPath,
		Name:     "x.txt",
		Size:     1,
		Body:     strings.NewReader("x"),
	}); err == nil || err.Error() != "canvasauth: cross-origin upload confirmation Location rejected" {
		t.Errorf("foreign confirmation error = %v, want cross-origin rejection", err)
	}
	if foreignRedirects.Load() != 1 || foreignConfirmHits.Load() != 0 {
		t.Errorf("foreign confirmation: storage redirects = %d, confirmation hits = %d, want 1 and 0", foreignRedirects.Load(), foreignConfirmHits.Load())
	}
	arbPath, _ := CourseFilesUploadPath(14)
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: arbPath,
		Name:     "x.txt",
		Size:     1,
		Body:     strings.NewReader("x"),
	}); err == nil {
		t.Fatal("expected arbitrary same-origin non-create_success confirmation POST rejection")
	}
	if arbRouteHits.Load() != 0 {
		t.Fatalf("forbidden non-create_success confirmation POST reached server %d times", arbRouteHits.Load())
	}

	// Branch D: Confirmation POST must NOT replay on 401.
	confirm401Path, _ := CourseFilesUploadPath(11)
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: confirm401Path,
		Name:     "once.txt",
		Size:     1,
		Body:     strings.NewReader("x"),
	}); err == nil {
		t.Fatal("expected 401 on confirm")
	}
	if confirmAttempts.Load() != 1 {
		t.Fatalf("confirm POST replayed %d times", confirmAttempts.Load())
	}

	// Branch E: Early 201 response when body is not yet consumed must FAIL, not report false success!
	earlyPath, _ := CourseFilesUploadPath(12)
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: earlyPath,
		Name:     "early.txt",
		Size:     100,
		Body:     &blockingReader{},
	}); err == nil {
		t.Fatal("expected error when server returned early 201 before upload body reached EOF")
	}

	// Branch E2: Early 413 rejection must surface HTTP 413 *APIError (not a stream completion error).
	early413Path, _ := CourseFilesUploadPath(13)
	_, err = client.Upload(context.Background(), UploadRequest{
		InitPath: early413Path,
		Name:     "huge.txt",
		Size:     5,
		Body:     strings.NewReader("hello"),
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected *APIError(413), got %v", err)
	}

	// Branch F: Reader returning (0, nil) before extra trailing byte MUST fail (not treat (0, nil) as EOF).
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: SelfFilesUploadPath(),
		Name:     "extra.txt",
		Size:     5,
		Body:     &zeroThenExtraReader{data: []byte("hello"), extra: []byte("!")},
	}); err == nil {
		t.Fatal("expected error when reader returned (0, nil) then extra byte past Size")
	}
}

func TestUploadAndSubmitAssignmentNoReplayAndRejectsSessionSwitch(t *testing.T) {
	t.Parallel()

	var submitAttempts, tenantBSubmitAttempts atomic.Int32
	var gotFileIDs []string
	var gotComment string

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 9001, "display_name": "solution.go"})
	}))
	defer storageSrv.Close()

	canvasSrvB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenantBSubmitAttempts.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 999, "workflow_state": "submitted"})
	}))
	defer canvasSrvB.Close()

	var store *MemoryStore
	var switchOnUpload atomic.Bool
	canvasSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/courses/10/assignments/20/submissions/self/files":
			if switchOnUpload.Load() && store != nil {
				// Switch session in store to Tenant B right after upload initiation!
				_ = store.Update(context.Background(), func(s *Session) error {
					s.BaseURL = canvasSrvB.URL
					s.Token.AccessToken = "tenant-b-tok"
					return nil
				})
			}
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/put","upload_params":{"k":"v"}}`))
		case "/api/v1/courses/10/assignments/20/submissions":
			submitAttempts.Add(1)
			_ = r.ParseForm()
			gotFileIDs = r.Form["submission[file_ids][]"]
			gotComment = r.Form.Get("comment[text_comment]")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":              501,
				"assignment_id":   20,
				"workflow_state":  "submitted",
				"submission_type": "online_upload",
			})
		case "/api/v1/courses/10/assignments/99/submissions":
			submitAttempts.Add(1)
			http.Error(w, `{}`, http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	client := newDualServerTestClient(t, canvasSrv, storageSrv)

	sub, uploaded, err := client.UploadAndSubmitFiles(context.Background(), 10, 20, []UploadRequest{
		{Name: "solution.go", ContentType: "text/plain", Size: 12, Body: strings.NewReader("package main")},
	}, "Done!")
	if err != nil {
		t.Fatalf("UploadAndSubmitFiles: %v", err)
	}
	if sub.ID != 501 || len(uploaded) != 1 || uploaded[0].ID != 9001 {
		t.Fatalf("unexpected submit result: sub=%+v uploaded=%+v", sub, uploaded)
	}
	if strings.Join(gotFileIDs, ",") != "9001" || gotComment != "Done!" {
		t.Fatalf("unexpected form fields: file_ids=%v comment=%q", gotFileIDs, gotComment)
	}

	// Submit POST 401 must NOT be replayed.
	submitAttempts.Store(0)
	if _, err := client.SubmitAssignment(context.Background(), 10, 99, SubmitRequest{
		SubmissionType: SubmissionOnlineUpload,
		FileIDs:        []int64{9001},
	}); err == nil {
		t.Fatal("expected 401 failure on submit")
	}
	if submitAttempts.Load() != 1 {
		t.Fatalf("SubmitAssignment replayed POST %d times", submitAttempts.Load())
	}

	// Session switch from Canvas A to Canvas B mid-UploadAndSubmitFiles MUST abort before submitting A's file ID to B!
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	store = NewMemoryStore(Session{
		BaseURL:  canvasSrv.URL,
		ClientID: "cid",
		Token:    Token{AccessToken: "canvas-bearer-secret", RefreshToken: "ref", Expiry: now.Add(time.Hour)},
	})
	ts, _ := NewTokenSource(TokenSourceConfig{Store: store, Now: func() time.Time { return now }})
	muxCanvas := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if "https://"+req.URL.Host == canvasSrv.URL {
				return canvasSrv.Client().Transport.RoundTrip(req)
			}
			return canvasSrvB.Client().Transport.RoundTrip(req)
		}),
	}
	switchClient, _ := NewClient(ClientConfig{
		TokenSource:         ts,
		HTTPClient:          muxCanvas,
		StorageHTTPClient:   storageSrv.Client(),
		AllowPrivateStorage: true,
	})
	switchOnUpload.Store(true)
	_, uploadedBeforeAbort, err := switchClient.UploadAndSubmitFiles(context.Background(), 10, 20, []UploadRequest{
		{Name: "solution.go", Size: 12, Body: strings.NewReader("package main")},
	}, "")
	if err == nil {
		t.Fatal("expected error when session switched to Canvas B mid-operation")
	}
	if tenantBSubmitAttempts.Load() != 0 {
		t.Fatalf("submitted Canvas A's file ID to Canvas B %d times!", tenantBSubmitAttempts.Load())
	}
	if len(uploadedBeforeAbort) != 1 || uploadedBeforeAbort[0].ID != 9001 {
		t.Fatalf("expected already-uploaded file returned for reconciliation, got %+v", uploadedBeforeAbort)
	}

	// Same-origin account switch (User 1 -> User 2 on the EXACT SAME Canvas host!) MUST also abort before submitting!
	var user2Submits atomic.Int32
	var sameOriginStore *MemoryStore
	sameOriginSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/courses/10/assignments/20/submissions/self/files":
			_ = sameOriginStore.Update(context.Background(), func(s *Session) error {
				s.UserID = 222 // switch to different student account on same Canvas origin!
				s.Token.AccessToken = "user-2-token"
				return nil
			})
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/put","upload_params":{"k":"v"}}`))
		case "/api/v1/courses/10/assignments/20/submissions":
			user2Submits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 600})
		default:
			http.NotFound(w, r)
		}
	}))
	defer sameOriginSrv.Close()

	sameOriginStore = NewMemoryStore(Session{
		BaseURL:  sameOriginSrv.URL,
		ClientID: "cid",
		UserID:   111,
		Token:    Token{AccessToken: "user-1-token", RefreshToken: "ref", Expiry: now.Add(time.Hour)},
	})
	sameTS, _ := NewTokenSource(TokenSourceConfig{Store: sameOriginStore, Now: func() time.Time { return now }})
	sameClient, _ := NewClient(ClientConfig{
		TokenSource:         sameTS,
		HTTPClient:          sameOriginSrv.Client(),
		StorageHTTPClient:   storageSrv.Client(),
		AllowPrivateStorage: true,
	})
	if _, _, err := sameClient.UploadAndSubmitFiles(context.Background(), 10, 20, []UploadRequest{
		{Name: "solution.go", Size: 12, Body: strings.NewReader("package main")},
	}, ""); err == nil {
		t.Fatal("expected error when same-origin account switched mid-UploadAndSubmitFiles")
	}
	if user2Submits.Load() != 0 {
		t.Fatalf("submitted User 1's file IDs under User 2's session %d times!", user2Submits.Load())
	}
}

func TestWrappedPooledTransportCannotReplayConfirmationPOST(t *testing.T) {
	t.Parallel()

	var confirmHits atomic.Int32
	var canvasSrv *httptest.Server

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		http.Redirect(w, r, canvasSrv.URL+"/api/v1/files/1/create_success", http.StatusFound)
	}))
	defer storageSrv.Close()

	canvasSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/courses/10/files":
			// First request establishes a pooled HTTP/1.1 keep-alive connection.
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/put","upload_params":{"k":"v"}}`))
		case "/api/v1/files/1/create_success":
			confirmHits.Add(1)
			// Simulate server committing confirmation then immediately dropping the reused socket!
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			http.Error(w, "hijack failed", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	// Wrap canvasSrv's pooled *http.Transport in a custom RoundTripper: the non-replayable POST
	// body ensures neither HTTP/1.1 nor HTTP/2 can transparently replay confirmation.
	pooledWrapped := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return canvasSrv.Client().Transport.RoundTrip(req)
		}),
	}
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	ts, _ := NewTokenSource(TokenSourceConfig{
		Store: NewMemoryStore(Session{
			BaseURL:  canvasSrv.URL,
			ClientID: "cid",
			UserID:   42,
			Token:    Token{AccessToken: "tok", RefreshToken: "ref", Expiry: now.Add(time.Hour)},
		}),
		Now: func() time.Time { return now },
	})
	client, err := NewClient(ClientConfig{
		TokenSource:         ts,
		HTTPClient:          pooledWrapped,
		StorageHTTPClient:   storageSrv.Client(),
		AllowPrivateStorage: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	initPath, _ := CourseFilesUploadPath(10)
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: initPath,
		Name:     "once.txt",
		Size:     4,
		Body:     strings.NewReader("data"),
	}); err == nil {
		t.Fatal("expected confirmation error after dropped connection")
	}
	if got := confirmHits.Load(); got != 1 {
		t.Fatalf("wrapped pooled transport replayed confirmation %d times (want 1)", got)
	}
}

func TestUploadCancellationDoesNotHangOnStalledReader(t *testing.T) {
	t.Parallel()

	startedRead := make(chan struct{})
	releaseReader := make(chan struct{})
	t.Cleanup(func() { close(releaseReader) })

	canvasSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"upload_url":"https://storage.example.test/put","upload_params":{"k":"v"}}`))
	}))
	defer canvasSrv.Close()

	// Simulate an HTTP/2-like transport where a writer goroutine remains blocked in req.Body.Read
	// when RoundTrip returns context.Canceled (previously deadlocked on exactSizeReader.mu in loadErr).
	stalledStorageClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			go func() {
				buf := make([]byte, 256)
				for {
					if _, err := req.Body.Read(buf); err != nil {
						return
					}
				}
			}()
			<-startedRead
			return nil, context.Canceled
		}),
	}
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	ts, _ := NewTokenSource(TokenSourceConfig{
		Store: NewMemoryStore(Session{
			BaseURL:  canvasSrv.URL,
			ClientID: "cid",
			UserID:   1,
			Token:    Token{AccessToken: "tok", RefreshToken: "ref", Expiry: now.Add(time.Hour)},
		}),
		Now: func() time.Time { return now },
	})
	client, err := NewClient(ClientConfig{
		TokenSource:         ts,
		HTTPClient:          canvasSrv.Client(),
		StorageHTTPClient:   stalledStorageClient,
		AllowPrivateStorage: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := client.Upload(context.Background(), UploadRequest{
			InitPath: SelfFilesUploadPath(),
			Name:     "stalled.bin",
			Size:     100,
			Body:     &channelBlockingReader{started: startedRead, ch: releaseReader},
		})
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected cancellation error on stalled reader")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Upload hung waiting on stalled reader after transport cancellation")
	}
}

func TestDownload401RefreshRejectsSameOriginAccountSwitch(t *testing.T) {
	t.Parallel()

	var downloadHits atomic.Int32
	canvasSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/files/55":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":   55,
				"size": 2,
				"url":  "https://" + r.Host + "/files/55/download",
			})
		case "/files/55/download":
			downloadHits.Add(1)
			w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
			http.Error(w, `{}`, http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer canvasSrv.Close()

	switchingSource := &swapOriginOnRefreshSource{
		initial: AuthSnapshot{BaseURL: canvasSrv.URL, ClientID: "cid", UserID: 111, AccessToken: "u1-stale"},
		after:   AuthSnapshot{BaseURL: canvasSrv.URL, ClientID: "cid", UserID: 222, AccessToken: "u2-fresh"},
	}
	client, err := NewClient(ClientConfig{
		TokenSource:         switchingSource,
		HTTPClient:          canvasSrv.Client(),
		AllowPrivateStorage: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	var buf bytes.Buffer
	if _, err := client.DownloadFile(context.Background(), 55, &buf); err == nil {
		t.Fatal("expected error when 401 refresh switched to another user on same origin")
	}
	if downloadHits.Load() != 1 {
		t.Fatalf("retried download under switched account (%d hits)", downloadHits.Load())
	}

	// Unknown UserID == 0 with empty AccountID must also fail closed on 401 refresh!
	downloadHits.Store(0)
	unknownSource := &swapOriginOnRefreshSource{
		initial: AuthSnapshot{BaseURL: canvasSrv.URL, ClientID: "cid", AccessToken: "u1-stale"},
		after:   AuthSnapshot{BaseURL: canvasSrv.URL, ClientID: "cid", AccessToken: "u2-fresh"},
	}
	unknownClient, _ := NewClient(ClientConfig{
		TokenSource:         unknownSource,
		HTTPClient:          canvasSrv.Client(),
		AllowPrivateStorage: true,
	})
	if _, err := unknownClient.DownloadFile(context.Background(), 55, &buf); err == nil {
		t.Fatal("expected 401 refresh with unknown UserID and empty AccountID to fail closed")
	}
	if downloadHits.Load() != 1 {
		t.Fatalf("retried download with unknown account continuity (%d hits)", downloadHits.Load())
	}
}

func TestHTTP2TLSConfirmationAndDownloadWithRotatedRefreshAndLearnedUserID(t *testing.T) {
	t.Parallel()

	var canvasH2 *httptest.Server
	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		http.Redirect(w, r, canvasH2.URL+"/api/v1/files/321/create_success", http.StatusFound)
	}))
	defer storageSrv.Close()

	canvasH2 = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth2/token":
			// Rotate refresh_token AND report newly learned user.id = 42.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-tok-2",
				"refresh_token": "rotated-ref-2",
				"expires_in":    3600,
				"user":          map[string]any{"id": 42, "name": "Ada"},
			})
		case "/api/v1/courses/10/files":
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/put","upload_params":{"k":"v"}}`))
		case "/api/v1/files/321/create_success":
			if r.Method != http.MethodPost {
				http.Error(w, "want POST", http.StatusMethodNotAllowed)
				return
			}
			if r.ProtoMajor != 1 {
				http.Error(w, "expected HTTP/1.1 confirmation", http.StatusHTTPVersionNotSupported)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 321, "display_name": "h2.txt"})
		case "/api/v1/files/321":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           321,
				"display_name": "h2.txt",
				"size":         5,
				"url":          canvasH2.URL + "/files/321/download",
			})
		case "/files/321/download":
			if r.Header.Get("Authorization") != "Bearer fresh-tok-2" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="canvas-lms"`)
				http.Error(w, `{}`, http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("hello"))
		default:
			http.NotFound(w, r)
		}
	}))
	canvasH2.EnableHTTP2 = true
	canvasH2.StartTLS()
	defer canvasH2.Close()

	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	store := NewMemoryStore(Session{
		BaseURL:      canvasH2.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		UserID:       0, // starts without UserID
		Token:        Token{AccessToken: "stale-tok-1", RefreshToken: "orig-ref-1", Expiry: now.Add(time.Hour)},
	})
	ts, err := NewTokenSource(TokenSourceConfig{
		Store: store,
		OAuth: &OAuthClient{HTTPClient: canvasH2.Client(), Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	// Explicitly enable HTTP/2 via Go 1.24 Transport.Protocols on the caller's Canvas client;
	// confirmation POST must still downgrade cleanly to HTTP/1.1.
	h2Client := canvasH2.Client()
	h2Tr := h2Client.Transport.(*http.Transport).Clone()
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)
	h2Tr.Protocols = protos
	h2Client = &http.Client{Transport: h2Tr}

	client, err := NewClient(ClientConfig{
		TokenSource:         ts,
		HTTPClient:          h2Client,
		StorageHTTPClient:   storageSrv.Client(),
		AllowPrivateStorage: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 1) Upload confirmation against HTTP/2-enabled TLS server succeeds over HTTP/1.1 (even with Protocols.SetHTTP2(true)).
	initPath, _ := CourseFilesUploadPath(10)
	f, err := client.Upload(context.Background(), UploadRequest{
		InitPath: initPath,
		Name:     "h2.txt",
		Size:     5,
		Body:     strings.NewReader("hello"),
	})
	if err != nil || f.ID != 321 {
		t.Fatalf("Upload against HTTP/2 TLS server failed: f=%+v err=%v", f, err)
	}

	// 1b) DoRaw POST preserves io.Closer on caller-supplied request body.
	tracked := &trackCloseBody{Reader: strings.NewReader(`{"ok":true}`)}
	resp, err := client.DoRaw(context.Background(), http.MethodPost, "/api/v1/courses/10/files", nil, "application/json", tracked)
	if err != nil {
		t.Fatalf("DoRaw POST: %v", err)
	}
	_ = resp.Body.Close()
	if !tracked.closed {
		t.Fatal("DoRaw did not close caller-provided io.ReadCloser body")
	}

	// 2) DownloadFile starting with UserID=0 succeeds across 401 refresh that rotates refresh_token AND learns UserID=42.
	var buf bytes.Buffer
	meta, err := client.DownloadFile(context.Background(), 321, &buf)
	if err != nil || buf.String() != "hello" || meta.BytesWritten != 5 {
		t.Fatalf("DownloadFile across refresh rotation + learned UserID failed: meta=%+v body=%q err=%v", meta, buf.String(), err)
	}
}

type channelBlockingReader struct {
	started chan struct{}
	ch      <-chan struct{}
}

func (r *channelBlockingReader) Read([]byte) (int, error) {
	if r.started != nil {
		select {
		case <-r.started:
		default:
			close(r.started)
		}
	}
	<-r.ch
	return 0, io.EOF
}

type zeroThenExtraReader struct {
	data     []byte
	extra    []byte
	sentData bool
	sentZero bool
	sentAll  bool
}

func (z *zeroThenExtraReader) Read(p []byte) (int, error) {
	if !z.sentData {
		n := copy(p, z.data)
		z.data = z.data[n:]
		if len(z.data) == 0 {
			z.sentData = true
		}
		return n, nil
	}
	if !z.sentZero {
		z.sentZero = true
		return 0, nil // must NOT be mistaken for EOF
	}
	if !z.sentAll {
		z.sentAll = true
		return copy(p, z.extra), nil
	}
	return 0, io.EOF
}

type blockingReader struct{}

func (b *blockingReader) Read([]byte) (int, error) {
	return 0, errors.New("stream aborted early")
}

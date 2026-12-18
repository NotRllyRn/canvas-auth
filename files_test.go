package canvasauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newDualServerTestClient(t *testing.T, canvasSrv, storageSrv *httptest.Server) *Client {
	t.Helper()
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	mux := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if "https://"+req.URL.Host == canvasSrv.URL {
				return canvasSrv.Client().Transport.RoundTrip(req)
			}
			if storageSrv != nil && "https://"+req.URL.Host == storageSrv.URL {
				return storageSrv.Client().Transport.RoundTrip(req)
			}
			return http.DefaultTransport.RoundTrip(req)
		}),
	}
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
		OAuth: &OAuthClient{HTTPClient: mux, Now: func() time.Time { return now }},
		Now:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	c, err := NewClient(ClientConfig{
		TokenSource: ts,
		HTTPClient:  mux,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestDownloadIsolationHTMLHandoutAndBounceProtection(t *testing.T) {
	t.Parallel()

	var canvasSrv *httptest.Server
	var storageGotAuth, storageGotCookie, storageGotReferer string
	var bounceGotAuth string

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storageGotAuth = r.Header.Get("Authorization")
		storageGotCookie = r.Header.Get("Cookie")
		storageGotReferer = r.Header.Get("Referer")
		switch r.URL.Path {
		case "/signed/handout.html":
			// Legitimate HTML course handout must download cleanly!
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><body>Syllabus</body></html>"))
		case "/signed/bounce-back":
			// External storage tries to bounce back to Canvas origin — must NOT re-attach Bearer!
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
				http.Error(w, `{}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           55,
				"display_name": "handout.html",
				"content-type": "text/html",
				"url":          canvasSrv.URL + "/files/55/download?download_frd=1",
			})
		case "/files/55/download":
			if r.Header.Get("Authorization") != "Bearer canvas-bearer-secret" {
				http.Error(w, `{}`, http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, storageSrv.URL+"/signed/handout.html?sig=SECRET_SIG", http.StatusFound)
		case "/api/v1/bounce-target":
			bounceGotAuth = r.Header.Get("Authorization")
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
	if storageGotAuth != "" || storageGotCookie != "" || storageGotReferer != "" {
		t.Fatalf("storage received credentials: auth=%q cookie=%q referer=%q", storageGotAuth, storageGotCookie, storageGotReferer)
	}

	// 2) External storage bouncing back to Canvas origin MUST NOT re-attach Bearer token.
	buf.Reset()
	if _, err := client.DownloadURL(context.Background(), storageSrv.URL+"/signed/bounce-back", &buf); err != nil {
		t.Fatalf("bounce download: %v", err)
	}
	if bounceGotAuth != "" {
		t.Fatalf("one-way credential boundary violated: bounce target got auth=%q", bounceGotAuth)
	}

	// 3) HTTPS -> HTTP downgrade rejected and signed URL not leaked.
	buf.Reset()
	if _, err := client.DownloadURL(context.Background(), storageSrv.URL+"/signed/downgrade?sig=SECRET_SIG", &buf); err == nil {
		t.Fatal("expected HTTPS downgrade rejection")
	} else if strings.Contains(err.Error(), "SECRET_SIG") {
		t.Fatalf("download error leaked signed URL: %v", err)
	}

	// 4) Login redirect returns ErrReauthRequired.
	buf.Reset()
	if _, err := client.DownloadURL(context.Background(), canvasSrv.URL+"/files/99/download", &buf); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("expected ErrReauthRequired on login redirect, got %v", err)
	}
}

func TestThreeStepUploadOrderBothBranchesAndCrossOriginConfirmRejection(t *testing.T) {
	t.Parallel()

	var canvasSrv *httptest.Server
	var storageAuth string
	var receivedFieldOrder []string
	var receivedFileBytes []byte
	var receivedContentLength int64

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storageAuth = r.Header.Get("Authorization")
		receivedContentLength = r.ContentLength
		receivedFieldOrder = nil
		receivedFileBytes = nil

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
				receivedFileBytes = data
			}
		}

		switch r.URL.Path {
		case "/upload-302":
			http.Redirect(w, r, canvasSrv.URL+"/api/v1/files/confirm/777", http.StatusFound)
		case "/upload-201":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 888, "display_name": "notes.txt"})
		case "/upload-evil-confirm":
			http.Redirect(w, r, "https://attacker.example/steal-token", http.StatusFound)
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
		switch r.URL.Path {
		case "/api/v1/courses/10/files":
			// Return specific key order: z_first, a_second, key — must be preserved before file!
			_, _ = w.Write([]byte(`{"upload_url":"` + storageSrv.URL + `/upload-302","file_param":"file","upload_params":{"z_first":"1","a_second":"2","key":"k3"}}`))
		case "/api/v1/files/confirm/777":
			if r.Method != http.MethodGet {
				http.Error(w, "confirm must be GET", http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "display_name": "hw1.pdf"})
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

	// Branch A: 302 redirect confirm on Canvas origin + exact param ordering + file last + exact Content-Length + zero storage auth.
	payload := []byte("PDF-BYTES-12345")
	initPath, _ := CourseFilesUploadPath(10)
	f, err := client.Upload(context.Background(), UploadRequest{
		InitPath:    initPath,
		Name:        "hw1.pdf",
		ContentType: "application/pdf",
		Size:        int64(len(payload)),
		Body:        bytes.NewReader(payload),
	})
	if err != nil {
		t.Fatalf("Upload (302 branch): %v", err)
	}
	if f.ID != 777 || f.DisplayName != "hw1.pdf" {
		t.Fatalf("unexpected confirmed file: %+v", f)
	}
	if storageAuth != "" {
		t.Fatalf("storage upload leaked Authorization=%q", storageAuth)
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

	// Branch C: Cross-origin confirmation redirect MUST be rejected (never send Bearer to attacker).
	badPath, _ := FolderFilesUploadPath(9)
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: badPath,
		Name:     "x.txt",
		Size:     1,
		Body:     strings.NewReader("x"),
	}); err == nil {
		t.Fatal("expected cross-origin confirm Location rejection")
	}

	// Declared Size mismatch fails cleanly.
	if _, err := client.Upload(context.Background(), UploadRequest{
		InitPath: SelfFilesUploadPath(),
		Name:     "short.txt",
		Size:     100,
		Body:     strings.NewReader("too short"),
	}); err == nil {
		t.Fatal("expected error when body shorter than declared Size")
	}
}

func TestUploadAndSubmitAssignmentNoReplayOn401(t *testing.T) {
	t.Parallel()

	var submitAttempts atomic.Int32
	var gotFileIDs []string
	var gotComment string

	storageSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 9001, "display_name": "solution.go"})
	}))
	defer storageSrv.Close()

	canvasSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/courses/10/assignments/20/submissions/self/files":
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
	_, err = client.SubmitAssignment(context.Background(), 10, 99, SubmitRequest{
		SubmissionType: SubmissionOnlineUpload,
		FileIDs:        []int64{9001},
	})
	if err == nil {
		t.Fatal("expected 401 failure on submit")
	}
	if submitAttempts.Load() != 1 {
		t.Fatalf("SubmitAssignment replayed POST %d times", submitAttempts.Load())
	}

	// SanitizeFilename rejects path traversal.
	for _, bad := range []string{"", ".", "..", "../a.txt", `a\b.txt`, "a\x00b.txt"} {
		if _, err := SanitizeFilename(bad); err == nil {
			t.Fatalf("SanitizeFilename accepted unsafe %q", bad)
		}
	}
}

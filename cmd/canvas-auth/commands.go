package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

const maxCLIInputBytes = 10 << 20 // 10 MiB cap for @file and stdin flags

func (a *app) cmdLogin(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var domain, purpose, callbackURL, rawCode string
	var clientID, clientSecret, redirectURI, scope string
	fs.StringVar(&domain, "domain", "", "Canvas institution domain (e.g. canvas.example.edu)")
	fs.StringVar(&purpose, "purpose", canvasauth.DefaultPurpose, "token purpose shown in Canvas settings")
	fs.StringVar(&callbackURL, "callback", "", "full callback URL (optional; otherwise read from stdin)")
	fs.StringVar(&rawCode, "raw-code", "", "raw authorization code (skips callback state check)")
	fs.StringVar(&clientID, "client-id", "", "optional custom OAuth client_id (skips mobile_verify)")
	fs.StringVar(&clientSecret, "client-secret", "", "optional custom OAuth client_secret")
	fs.StringVar(&redirectURI, "redirect-uri", "", "optional custom OAuth redirect_uri")
	fs.StringVar(&scope, "scope", "", "optional OAuth scope")

	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || (domain != "" && len(pos) > 0) {
		return usageError{msg: "usage: login --domain <canvas.example.edu> [flags]"}
	}
	if domain == "" && len(pos) == 1 {
		domain = pos[0]
	}
	if strings.TrimSpace(domain) == "" && g.baseURL != "" {
		domain = g.baseURL
	}
	if strings.TrimSpace(domain) == "" {
		return usageError{msg: "login requires --domain <canvas.example.edu>"}
	}
	if callbackURL != "" && rawCode != "" {
		return usageError{msg: "cannot pass both --callback and --raw-code"}
	}
	if clientID == "" && (clientSecret != "" || redirectURI != "" || scope != "") {
		return usageError{msg: "--client-secret, --redirect-uri, and --scope require --client-id"}
	}

	store, storePath, err := a.openFileStoreForLogin(g)
	if err != nil {
		return err
	}

	oauth := a.newOAuth()
	var login *canvasauth.Login
	if clientID != "" {
		base := strings.TrimSpace(domain)
		if !strings.Contains(base, "://") {
			base = "https://" + strings.TrimSuffix(base, "/")
		}
		login, err = oauth.BeginLogin(canvasauth.LoginOptions{
			BaseURL:      base,
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURI:  redirectURI,
			Purpose:      purpose,
			Scope:        scope,
		})
	} else {
		login, err = oauth.BeginMobileLogin(ctx, domain, purpose)
	}
	if err != nil {
		return err
	}

	var sess canvasauth.Session
	switch {
	case rawCode != "":
		sess, err = login.CompleteWithCode(ctx, rawCode)
	case callbackURL != "":
		sess, err = login.Complete(ctx, callbackURL)
	default:
		fmt.Fprintln(a.stderr, "Open this URL in any browser and sign in:")
		fmt.Fprintln(a.stderr, "")
		fmt.Fprintln(a.stderr, "  "+login.URL())
		fmt.Fprintln(a.stderr, "")
		fmt.Fprintln(a.stderr, "After signing in, your browser will land on a 404 callback page containing ?code=...")
		fmt.Fprint(a.stderr, "Paste the full final callback URL and press Enter: ")
		reader := bufio.NewReader(a.stdin)
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return usageError{msg: "no callback URL provided"}
		}
		sess, err = login.Complete(ctx, line)
	}
	if err != nil {
		return err
	}
	if err := verifyPinnedOrigin(g.baseURL, sess.BaseURL); err != nil {
		return err
	}

	if err := store.Update(ctx, func(s *canvasauth.Session) error {
		*s = sess
		return nil
	}); err != nil {
		return err
	}

	return a.writeJSON(map[string]any{
		"status":    "ok",
		"store":     storePath,
		"base_url":  sess.BaseURL,
		"user_id":   sess.UserID,
		"user_name": sess.UserName,
		"expiry":    sess.Token.Expiry,
	})
}

func (a *app) cmdStatus(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var verify bool
	fs.BoolVar(&verify, "verify", false, "verify credentials live against /api/v1/users/self")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "status takes no positional arguments"}
	}

	client, _, store, source, err := a.openClient(g)
	if err != nil {
		return err
	}
	sess, err := store.Load(ctx)
	if err != nil {
		return err
	}
	if err := verifyPinnedOrigin(g.baseURL, sess.BaseURL); err != nil {
		return err
	}

	var verifiedUser *canvasauth.User
	if verify {
		u, err := client.WhoAmI(ctx)
		if err != nil {
			return err
		}
		verifiedUser = &u
		// Reload after WhoAmI so expiry/access_valid reflect any refresh that just occurred.
		if refreshed, reloadErr := store.Load(ctx); reloadErr == nil {
			sess = refreshed
		}
	}

	out := map[string]any{
		"source":            source,
		"base_url":          sess.BaseURL,
		"user_id":           sess.UserID,
		"user_name":         sess.UserName,
		"expiry":            sess.Token.Expiry,
		"access_valid":      sess.Token.Valid(time.Now(), 60*time.Second),
		"has_refresh_token": sess.Token.RefreshToken != "",
	}
	if verifiedUser != nil {
		out["verified"] = true
		out["user_id"] = verifiedUser.ID
		out["user_name"] = verifiedUser.Name
	}
	return a.writeJSON(out)
}

func (a *app) cmdBundle(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var outPath string
	var unsafeStdout bool
	fs.StringVar(&outPath, "out", "", "write bundle atomically to a 0600 file")
	fs.BoolVar(&unsafeStdout, "unsafe-stdout", false, "allow printing secret bundle to an interactive terminal")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "bundle takes no positional arguments"}
	}
	if outPath == "" && a.stdoutIsTTY && !unsafeStdout {
		return usageError{msg: "refusing to print secret bundle to a terminal; pipe stdout, use --out PATH, or pass --unsafe-stdout"}
	}

	store, _, err := a.openStore(g)
	if err != nil {
		return err
	}
	sess, err := store.Load(ctx)
	if err != nil {
		return err
	}
	if err := verifyPinnedOrigin(g.baseURL, sess.BaseURL); err != nil {
		return err
	}
	encoded, err := canvasauth.EncodeBundle(sess)
	if err != nil {
		return err
	}

	if outPath != "" {
		return writeFileAtomic(outPath, 0o600, func(w io.Writer) error {
			_, err := io.WriteString(w, encoded+"\n")
			return err
		})
	}
	_, err = fmt.Fprintln(a.stdout, encoded)
	return err
}

func (a *app) cmdToken(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var forceRefresh, unsafeStdout bool
	fs.BoolVar(&forceRefresh, "refresh", false, "force token refresh before printing")
	fs.BoolVar(&unsafeStdout, "unsafe-stdout", false, "allow printing bearer token to an interactive terminal")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "token takes no positional arguments"}
	}
	if a.stdoutIsTTY && !unsafeStdout {
		return usageError{msg: "refusing to print bearer token to a terminal; pipe stdout or pass --unsafe-stdout"}
	}

	_, ts, store, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	var snap canvasauth.AuthSnapshot
	if forceRefresh {
		sess, loadErr := store.Load(ctx)
		if loadErr != nil {
			return loadErr
		}
		if err := verifyPinnedOrigin(g.baseURL, sess.BaseURL); err != nil {
			return err
		}
		snap, err = ts.RefreshSnapshotAfter401(ctx, sess.Token.AccessToken)
	} else {
		snap, err = ts.Snapshot(ctx)
	}
	if err != nil {
		return err
	}
	if err := verifyPinnedOrigin(g.baseURL, snap.BaseURL); err != nil {
		return err
	}
	_, err = fmt.Fprintln(a.stdout, snap.AccessToken)
	return err
}

func (a *app) cmdWhoAmI(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "whoami takes no positional arguments"}
	}
	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	u, err := client.WhoAmI(ctx)
	if err != nil {
		return err
	}
	return a.writeJSON(u)
}

func isValidHTTPMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func (a *app) cmdAPI(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var queries, forms stringSliceFlag
	var jsonArg string
	var paginateAll bool
	fs.Var(&queries, "query", "query parameter key=value (repeatable)")
	fs.Var(&forms, "form", "form field key=value (repeatable)")
	fs.StringVar(&jsonArg, "json", "", "JSON body string, @filepath, or @- for stdin")
	fs.BoolVar(&paginateAll, "all", false, "follow pagination and emit one JSON item per line (NDJSON)")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}

	var method, path string
	switch len(pos) {
	case 1:
		method = http.MethodGet
		path = pos[0]
	case 2:
		method = strings.ToUpper(pos[0])
		path = pos[1]
	default:
		return usageError{msg: "usage: api [METHOD] /api/v1/... [--query k=v] [--json ...] [--form k=v] [--all]"}
	}
	if !isValidHTTPMethod(method) {
		return usageError{msg: fmt.Sprintf("unsupported HTTP method %q", method)}
	}
	if jsonArg != "" && len(forms) > 0 {
		return usageError{msg: "cannot combine --json and --form"}
	}
	if paginateAll && (method != http.MethodGet || jsonArg != "" || len(forms) > 0) {
		return usageError{msg: "--all is only valid for GET requests without --json or --form"}
	}

	q, err := parseKeyValues(queries)
	if err != nil {
		return err
	}
	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}

	if paginateAll {
		var compact bytes.Buffer
		writeLine := func(raw []byte) error {
			compact.Reset()
			if err := json.Compact(&compact, raw); err == nil {
				_, err = fmt.Fprintln(a.stdout, compact.String())
				return err
			}
			_, err := fmt.Fprintln(a.stdout, string(bytes.TrimSpace(raw)))
			return err
		}
		for page, pageErr := range client.Pages(ctx, path, q) {
			if pageErr != nil {
				return pageErr
			}
			var items []json.RawMessage
			if err := json.Unmarshal(page, &items); err != nil {
				if err := writeLine(page); err != nil {
					return err
				}
				continue
			}
			for _, item := range items {
				if err := writeLine(item); err != nil {
					return err
				}
			}
		}
		return nil
	}

	var reqBody any
	if jsonArg != "" {
		raw, err := a.readStringOrFile(jsonArg)
		if err != nil {
			return err
		}
		if !json.Valid([]byte(raw)) {
			return usageError{msg: "--json value is not valid JSON"}
		}
		reqBody = json.RawMessage(raw)
	} else if len(forms) > 0 {
		fv, err := parseKeyValues(forms)
		if err != nil {
			return err
		}
		reqBody = fv
	}

	var rawOut json.RawMessage
	if err := client.Do(ctx, method, path, q, reqBody, &rawOut); err != nil {
		return err
	}
	if len(rawOut) == 0 {
		return nil
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, rawOut, "", "  ") == nil {
		_, err = fmt.Fprintln(a.stdout, pretty.String())
		return err
	}
	_, err = fmt.Fprintln(a.stdout, string(rawOut))
	return err
}

func (a *app) cmdGraphQL(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("graphql", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var queryArg, varsArg string
	fs.StringVar(&queryArg, "query", "", "GraphQL query string, @filepath, or @- for stdin")
	fs.StringVar(&varsArg, "vars", "", "JSON variables string, @filepath, or @- for stdin")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || (queryArg != "" && len(pos) > 0) {
		return usageError{msg: "usage: graphql --query <query|@file|@-> [--vars <json|@file|@->]"}
	}
	if queryArg == "" && len(pos) == 1 {
		queryArg = pos[0]
	}
	if strings.TrimSpace(queryArg) == "" {
		return usageError{msg: "graphql requires --query <query|@file|@->"}
	}
	if queryArg == "@-" && varsArg == "@-" {
		return usageError{msg: "cannot read both --query and --vars from stdin (@-)"}
	}
	query, err := a.readStringOrFile(queryArg)
	if err != nil {
		return err
	}
	var vars map[string]any
	if varsArg != "" {
		rawVars, err := a.readStringOrFile(varsArg)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(rawVars), &vars); err != nil {
			return usageError{msg: "--vars must be a valid JSON object"}
		}
	}

	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	raw, gqlErr := client.GraphQLRaw(ctx, query, vars)
	var writeErr error
	if len(raw) > 0 {
		var pretty bytes.Buffer
		if json.Indent(&pretty, raw, "", "  ") == nil {
			_, writeErr = fmt.Fprintln(a.stdout, pretty.String())
		} else {
			_, writeErr = fmt.Fprintln(a.stdout, string(raw))
		}
	}
	if gqlErr != nil {
		return gqlErr
	}
	return writeErr
}

func (a *app) cmdCourses(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("courses", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var state string
	var includes stringSliceFlag
	fs.StringVar(&state, "state", "active", "enrollment_state filter (active, completed, or empty for all)")
	fs.Var(&includes, "include", "include[] fields (repeatable)")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "courses takes no positional arguments"}
	}
	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	courses, err := client.ListCourses(ctx, canvasauth.CoursesOptions{
		EnrollmentState: state,
		Include:         includes,
	})
	if err != nil {
		return err
	}
	return a.writeJSON(courses)
}

func (a *app) cmdAssignments(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("assignments", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID int64
	var bucket, orderBy string
	var includes stringSliceFlag
	fs.Int64Var(&courseID, "course", 0, "Canvas course ID")
	fs.StringVar(&bucket, "bucket", "", "assignment bucket filter (upcoming, undated, overdue, future)")
	fs.StringVar(&orderBy, "order-by", "", "order_by field (due_at, position, name)")
	fs.Var(&includes, "include", "include[] fields (repeatable)")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "assignments takes no positional arguments"}
	}
	courseID = a.resolveCourseID(courseID)
	if courseID <= 0 {
		return usageError{msg: "assignments requires --course <id> (or CANVAS_COURSE_ID)"}
	}
	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	items, err := client.ListAssignments(ctx, courseID, canvasauth.AssignmentsOptions{
		Bucket:  bucket,
		OrderBy: orderBy,
		Include: includes,
	})
	if err != nil {
		return err
	}
	return a.writeJSON(items)
}

func (a *app) cmdModules(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("modules", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID int64
	var includeItems bool
	fs.Int64Var(&courseID, "course", 0, "Canvas course ID")
	fs.BoolVar(&includeItems, "items", true, "include module items")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "modules takes no positional arguments"}
	}
	courseID = a.resolveCourseID(courseID)
	if courseID <= 0 {
		return usageError{msg: "modules requires --course <id> (or CANVAS_COURSE_ID)"}
	}
	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	mods, err := client.ListModules(ctx, courseID, includeItems)
	if err != nil {
		return err
	}
	return a.writeJSON(mods)
}

func (a *app) cmdFiles(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID int64
	var search, sortBy string
	fs.Int64Var(&courseID, "course", 0, "Canvas course ID")
	fs.StringVar(&search, "search", "", "search_term filter")
	fs.StringVar(&sortBy, "sort", "", "sort field")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "files takes no positional arguments"}
	}
	courseID = a.resolveCourseID(courseID)
	if courseID <= 0 {
		return usageError{msg: "files requires --course <id> (or CANVAS_COURSE_ID)"}
	}
	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	files, err := client.ListFiles(ctx, courseID, canvasauth.FilesOptions{
		SearchTerm: search,
		Sort:       sortBy,
	})
	if err != nil {
		return err
	}
	return a.writeJSON(files)
}

func (a *app) cmdDownload(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var fileID int64
	var outPath, outDir string
	fs.Int64Var(&fileID, "file", 0, "Canvas file ID")
	fs.StringVar(&outPath, "out", "", "exact output file path (written atomically)")
	fs.StringVar(&outDir, "dir", "", "output directory (filename derived safely from Canvas metadata)")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || (fileID != 0 && len(pos) > 0) {
		return usageError{msg: "usage: download <file-id> --out <path> | --dir <dir>"}
	}
	if fileID == 0 && len(pos) == 1 {
		parsed, err := strconv.ParseInt(pos[0], 10, 64)
		if err != nil || parsed <= 0 {
			return usageError{msg: "download requires a positive Canvas file ID"}
		}
		fileID = parsed
	}
	if fileID <= 0 {
		return usageError{msg: "download requires <file-id> or --file <id>"}
	}
	if (outPath == "" && outDir == "") || (outPath != "" && outDir != "") {
		return usageError{msg: "download requires exactly one of --out <path> or --dir <dir>"}
	}

	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}

	destPath := outPath
	if outDir != "" {
		meta, err := client.GetFile(ctx, fileID)
		if err != nil {
			return err
		}
		name := meta.DisplayName
		if name == "" {
			name = meta.Filename
		}
		safeName, err := canvasauth.SanitizeFilename(name)
		if err != nil {
			return fmt.Errorf("unsafe remote filename: %w", err)
		}
		destPath = filepath.Join(outDir, safeName)
	}

	var dlMeta canvasauth.DownloadMeta
	if err := writeFileAtomic(destPath, 0o644, func(w io.Writer) error {
		var dlErr error
		dlMeta, dlErr = client.DownloadFile(ctx, fileID, w)
		return dlErr
	}); err != nil {
		return err
	}

	return a.writeJSON(map[string]any{
		"file_id":       dlMeta.FileID,
		"path":          destPath,
		"filename":      dlMeta.Filename,
		"content_type":  dlMeta.ContentType,
		"bytes_written": dlMeta.BytesWritten,
	})
}

func (a *app) cmdUpload(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID, folderID, assignmentID int64
	var selfTarget bool
	var initPath, name, contentType, folderPath, onDuplicate string
	fs.Int64Var(&courseID, "course", 0, "upload to course files")
	fs.Int64Var(&folderID, "folder", 0, "upload to folder ID")
	fs.Int64Var(&assignmentID, "assignment", 0, "upload to assignment submission files (requires --course)")
	fs.BoolVar(&selfTarget, "self", false, "upload to current user's personal files")
	fs.StringVar(&initPath, "init-path", "", "explicit Canvas upload initiation API path")
	fs.StringVar(&name, "name", "", "remote filename (defaults to local basename)")
	fs.StringVar(&contentType, "content-type", "", "MIME content type (auto-detected if omitted)")
	fs.StringVar(&folderPath, "folder-path", "", "optional parent_folder_path")
	fs.StringVar(&onDuplicate, "on-duplicate", "", "optional duplicate policy: overwrite or rename")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{msg: "usage: upload [flags] <local-file>"}
	}
	if courseID < 0 || folderID < 0 || assignmentID < 0 {
		return usageError{msg: "course, folder, and assignment IDs must be positive"}
	}
	localPath := pos[0]

	targetCount := 0
	if initPath != "" {
		targetCount++
	}
	if selfTarget {
		targetCount++
	}
	if folderID > 0 {
		targetCount++
	}
	if courseID > 0 {
		targetCount++
	}
	if targetCount == 0 {
		courseID = a.resolveCourseID(0)
		if courseID > 0 {
			targetCount = 1
		}
	}
	if targetCount != 1 {
		return usageError{msg: "upload requires exactly one target: --course, --folder, --self, or --init-path"}
	}
	if assignmentID > 0 && courseID <= 0 {
		return usageError{msg: "--assignment requires --course (or CANVAS_COURSE_ID)"}
	}

	switch {
	case initPath != "":
	case selfTarget:
		initPath = canvasauth.SelfFilesUploadPath()
	case folderID > 0:
		initPath, err = canvasauth.FolderFilesUploadPath(folderID)
	case assignmentID > 0:
		initPath, err = canvasauth.SubmissionFilesUploadPath(courseID, assignmentID)
	default:
		initPath, err = canvasauth.CourseFilesUploadPath(courseID)
	}
	if err != nil {
		return usageError{msg: err.Error()}
	}

	f, size, detectedName, detectedCT, err := openRegularUploadFile(localPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	if name == "" {
		name = detectedName
	}
	if contentType == "" {
		contentType = detectedCT
	}

	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	uploaded, err := client.Upload(ctx, canvasauth.UploadRequest{
		InitPath:         initPath,
		Name:             name,
		ContentType:      contentType,
		Size:             size,
		ParentFolderPath: folderPath,
		OnDuplicate:      onDuplicate,
		Body:             f,
	})
	if err != nil {
		return err
	}
	return a.writeJSON(uploaded)
}

func (a *app) cmdSubmit(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("submit", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID, assignmentID int64
	var files stringSliceFlag
	var fileIDs int64SliceFlag
	var textBody, submitURL, comment string
	fs.Int64Var(&courseID, "course", 0, "Canvas course ID")
	fs.Int64Var(&assignmentID, "assignment", 0, "Canvas assignment ID")
	fs.Var(&files, "file", "local file path to upload and attach (repeatable)")
	fs.Var(&fileIDs, "file-id", "already-uploaded Canvas file ID to attach (repeatable)")
	fs.StringVar(&textBody, "text", "", "online_text_entry body, @filepath, or @- for stdin")
	fs.StringVar(&submitURL, "url", "", "online_url submission URL")
	fs.StringVar(&comment, "comment", "", "optional submission comment")
	pos, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "submit takes no positional arguments"}
	}
	courseID = a.resolveCourseID(courseID)
	if courseID <= 0 || assignmentID <= 0 {
		return usageError{msg: "submit requires --course <id> and --assignment <id>"}
	}

	modes := 0
	if len(files) > 0 || len(fileIDs) > 0 {
		modes++
	}
	if textBody != "" {
		modes++
	}
	if submitURL != "" {
		modes++
	}
	if modes != 1 {
		return usageError{msg: "submit requires exactly one submission payload: --file/--file-id, --text, or --url"}
	}
	if len(files) > 0 && len(fileIDs) > 0 {
		return usageError{msg: "cannot combine --file and --file-id in one submit command"}
	}

	client, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}

	if len(files) > 0 {
		var openFiles []*os.File
		defer func() {
			for _, of := range openFiles {
				_ = of.Close()
			}
		}()
		reqs := make([]canvasauth.UploadRequest, 0, len(files))
		for _, p := range files {
			of, size, name, ct, openErr := openRegularUploadFile(p)
			if openErr != nil {
				return openErr
			}
			openFiles = append(openFiles, of)
			reqs = append(reqs, canvasauth.UploadRequest{
				Name:        name,
				ContentType: ct,
				Size:        size,
				Body:        of,
			})
		}
		sub, uploaded, subErr := client.UploadAndSubmitFiles(ctx, courseID, assignmentID, reqs, comment)
		if subErr != nil {
			if len(uploaded) > 0 {
				ids := make([]string, len(uploaded))
				for i, uf := range uploaded {
					ids[i] = strconv.FormatInt(uf.ID, 10)
				}
				fmt.Fprintf(a.stderr, "note: uploaded file IDs reusable with --file-id: %s\n", strings.Join(ids, ", "))
			}
			return subErr
		}
		return a.writeJSON(sub)
	}

	var req canvasauth.SubmitRequest
	req.Comment = comment
	switch {
	case len(fileIDs) > 0:
		req.SubmissionType = canvasauth.SubmissionOnlineUpload
		req.FileIDs = fileIDs
	case textBody != "":
		body, readErr := a.readStringOrFile(textBody)
		if readErr != nil {
			return readErr
		}
		req.SubmissionType = canvasauth.SubmissionOnlineTextEntry
		req.Body = body
	case submitURL != "":
		req.SubmissionType = canvasauth.SubmissionOnlineURL
		req.URL = submitURL
	}

	sub, err := client.SubmitAssignment(ctx, courseID, assignmentID, req)
	if err != nil {
		return err
	}
	return a.writeJSON(sub)
}

func (a *app) resolveCourseID(flagVal int64) int64 {
	if flagVal > 0 {
		return flagVal
	}
	if raw := strings.TrimSpace(a.getenv("CANVAS_COURSE_ID")); raw != "" {
		if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
			return id
		}
	}
	return 0
}

func parseKeyValues(items []string) (url.Values, error) {
	q := url.Values{}
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, usageError{msg: fmt.Sprintf("expected key=value, got %q", item)}
		}
		q.Add(k, v)
	}
	return q, nil
}

func (a *app) readStringOrFile(val string) (string, error) {
	if !strings.HasPrefix(val, "@") {
		return val, nil
	}
	p := strings.TrimPrefix(val, "@")
	if p == "" {
		return "", usageError{msg: "empty @file path"}
	}
	if p == "-" {
		data, err := io.ReadAll(io.LimitReader(a.stdin, maxCLIInputBytes+1))
		if err != nil {
			return "", err
		}
		if len(data) > maxCLIInputBytes {
			return "", fmt.Errorf("stdin input exceeds %d byte limit", maxCLIInputBytes)
		}
		return string(data), nil
	}
	info, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", usageError{msg: fmt.Sprintf("%q is not a regular file", p)}
	}
	if info.Size() > maxCLIInputBytes {
		return "", fmt.Errorf("file %q exceeds %d byte limit", p, maxCLIInputBytes)
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !finfo.Mode().IsRegular() {
		return "", usageError{msg: fmt.Sprintf("%q is not a regular file", p)}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCLIInputBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxCLIInputBytes {
		return "", fmt.Errorf("file %q exceeds %d byte limit", p, maxCLIInputBytes)
	}
	return string(data), nil
}

func openRegularUploadFile(path string) (*os.File, int64, string, string, error) {
	pre, err := os.Stat(path)
	if err != nil {
		return nil, 0, "", "", err
	}
	if !pre.Mode().IsRegular() {
		return nil, 0, "", "", usageError{msg: fmt.Sprintf("%q is not a regular file", path)}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, "", "", err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, "", "", err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, "", "", usageError{msg: fmt.Sprintf("%q is not a regular file", path)}
	}
	base := filepath.Base(path)
	ct := mime.TypeByExtension(filepath.Ext(base))
	if ct == "" {
		ct = "application/octet-stream"
	}
	return f, info.Size(), base, ct, nil
}

func writeFileAtomic(destPath string, perm os.FileMode, writeFn func(io.Writer) error) error {
	if destPath == "" || strings.HasSuffix(destPath, string(filepath.Separator)) {
		return usageError{msg: "output path must name a file"}
	}
	if info, err := os.Lstat(destPath); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", destPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(destPath)
	dirPerm := os.FileMode(0o755)
	if perm&0o077 == 0 {
		dirPerm = 0o700
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".canvas-auth-out-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := writeFn(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

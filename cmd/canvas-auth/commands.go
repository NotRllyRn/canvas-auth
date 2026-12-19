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
	"slices"
	"strconv"
	"strings"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

const (
	maxCLIInputBytes = 10 << 20 // 10 MiB cap for @file and stdin flags
	maxSecretBytes   = 64 << 10 // 64 KiB cap for --client-secret-file
)

func (a *app) cmdLogin(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var domain, purpose, callbackURL, expectedState, rawCode string
	var clientID, clientSecretEnv, clientSecretFile, redirectURI, scope string
	var printURLOnly, listen, secretCommand bool
	var githubRepo string
	fs.StringVar(&githubRepo, "github-repo", "", "set CANVAS_AUTH_BUNDLE via gh in OWNER/REPO (no local copy)")
	fs.BoolVar(&secretCommand, "secret-command", false, "send bundle on stdin to an explicit command after -- (no local copy)")
	fs.BoolVar(&listen, "listen", false, "receive a registered custom OAuth callback on http://127.0.0.1:PORT/PATH")
	fs.StringVar(&domain, "domain", "", "Canvas institution domain (e.g. canvas.example.edu)")
	fs.StringVar(&purpose, "purpose", canvasauth.DefaultPurpose, "token purpose shown in Canvas settings")
	fs.BoolVar(&printURLOnly, "print-url", false, "print auth URL and state JSON without prompting (for two-step login)")
	fs.StringVar(&expectedState, "state", "", "expected OAuth state from a prior --print-url invocation")
	fs.StringVar(&callbackURL, "callback", "", "full callback URL (requires --state from --print-url)")
	fs.StringVar(&rawCode, "raw-code", "", "raw authorization code (skips callback state check)")
	fs.StringVar(&clientID, "client-id", "", "optional custom OAuth client_id (skips mobile_verify)")
	fs.StringVar(&clientSecretEnv, "client-secret-env", "", "env var name holding custom OAuth client_secret")
	fs.StringVar(&clientSecretFile, "client-secret-file", "", "0600 file path holding custom OAuth client_secret")
	fs.StringVar(&redirectURI, "redirect-uri", "", "optional custom OAuth redirect_uri")
	fs.StringVar(&scope, "scope", "", "optional OAuth scope")

	before, tail := args, []string(nil)
	if i := slices.Index(args, "--"); i >= 0 {
		before, tail = args[:i], args[i+1:]
	}
	pos, set, err := parseSubcommandFlags(fs, before)
	if err != nil {
		return err
	}
	if !secretCommand {
		pos = append(pos, tail...)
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
	if printURLOnly && (callbackURL != "" || rawCode != "" || expectedState != "") {
		return usageError{msg: "--print-url cannot be combined with --callback, --state, or --raw-code"}
	}
	if callbackURL != "" && rawCode != "" {
		return usageError{msg: "cannot pass both --callback and --raw-code"}
	}
	if rawCode != "" && expectedState != "" {
		return usageError{msg: "cannot pass both --raw-code and --state"}
	}
	if callbackURL != "" && strings.TrimSpace(expectedState) == "" {
		return usageError{msg: "--callback requires --state from a prior login --print-url"}
	}
	if clientSecretEnv != "" && clientSecretFile != "" {
		return usageError{msg: "cannot pass both --client-secret-env and --client-secret-file"}
	}
	if clientID == "" && (clientSecretEnv != "" || clientSecretFile != "" || redirectURI != "" || scope != "") {
		return usageError{msg: "--client-secret-env, --client-secret-file, --redirect-uri, and --scope require --client-id"}
	}
	if listen {
		if clientID == "" || printURLOnly || set["state"] || set["callback"] || set["raw-code"] {
			return usageError{msg: "--listen requires a fresh interactive login with --client-id and --redirect-uri"}
		}
		if _, err := canvasauth.LoopbackAddress(redirectURI); err != nil {
			return usageError{msg: err.Error()}
		}
	} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(redirectURI)), "http:") {
		return usageError{msg: "HTTP callbacks require --listen and a registered loopback address"}
	}

	var writer *secretWriter
	if set["github-repo"] || secretCommand {
		if set["github-repo"] && (githubRepo == "" || secretCommand) {
			return usageError{msg: "specify either --github-repo OWNER/REPO or --secret-command"}
		}
		// The destination-specific purpose must be present when Canvas issues
		// the code. A callback from a previous login may be for another repo.
		if printURLOnly || set["raw-code"] || set["callback"] || set["state"] {
			return usageError{msg: "CI setup requires a fresh login for this destination"}
		}
		if g.storePath != "" || a.hasEnvCreds() || a.getenv("CANVAS_CREDENTIALS_FILE") != "" {
			return usageError{msg: "CI login conflicts with local or environment stores"}
		}
		writer, err = newSecretWriter(githubRepo, tail)
		if err != nil {
			return err
		}
		purpose += " " + writer.label
	} else if a.interactive && !printURLOnly && !set["callback"] && !set["raw-code"] && !set["state"] &&
		g.storePath == "" && !a.hasEnvCreds() && a.getenv("CANVAS_CREDENTIALS_FILE") == "" {
		if err := a.selectLocal(ctx, &g); err != nil {
			return err
		}
	}
	if g.local {
		purpose += " checkout-" + profileID(g.storePath)
	}

	var clientSecret string
	if clientSecretEnv != "" {
		clientSecret = strings.TrimSpace(a.getenv(clientSecretEnv))
		if clientSecret == "" {
			return usageError{msg: fmt.Sprintf("env var %q for --client-secret-env is unset or empty", clientSecretEnv)}
		}
	} else if clientSecretFile != "" {
		sec, secErr := readPrivateSecretFile(clientSecretFile)
		if secErr != nil {
			return secErr
		}
		clientSecret = sec
	}

	var store *canvasauth.FileStore
	var storePath string
	if !printURLOnly && writer == nil {
		store, storePath, err = a.openFileStoreForLogin(g)
		if err != nil {
			return err
		}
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
	// Enforce --base-url pin BEFORE printing auth URL or sending any OAuth code exchange.
	if err := verifyPinnedOrigin(g.baseURL, login.BaseURL); err != nil {
		return err
	}
	if strings.TrimSpace(expectedState) != "" {
		login.State = strings.TrimSpace(expectedState)
	}

	if printURLOnly {
		return a.writeJSON(map[string]any{
			"base_url": login.BaseURL,
			"auth_url": login.URL(),
			"state":    login.State,
		})
	}

	var sess canvasauth.Session
	switch {
	case listen:
		sess, err = a.loopbackLogin(ctx, login)
	case rawCode != "":
		sess, err = login.CompleteWithCode(ctx, rawCode)
	case callbackURL != "":
		sess, err = login.Complete(ctx, callbackURL)
	default:
		if strings.TrimSpace(expectedState) == "" {
			fmt.Fprintln(a.stderr, "Open this URL in any browser and sign in:")
			fmt.Fprintln(a.stderr, "")
			fmt.Fprintln(a.stderr, "  "+login.URL())
			fmt.Fprintln(a.stderr, "")
			fmt.Fprintln(a.stderr, "After signing in, your browser will land on a 404 callback page containing ?code=...")
		}
		fmt.Fprint(a.stderr, "Paste the full final callback URL and press Enter: ")
		line, readErr := readLineWithContext(ctx, a.stdin)
		if readErr != nil {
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

	if writer != nil {
		if err := writer.write(ctx, sess); err != nil {
			return fmt.Errorf("check Canvas grant %s: %w", writer.label, err)
		}
		return a.writeJSON(map[string]any{
			"status": "ok", "destination": "CI secret", "github_repo": githubRepo, "grant_label": writer.label,
		})
	}
	if err := store.Update(ctx, func(s *canvasauth.Session) error {
		*s = sess
		return nil
	}); err != nil {
		return err
	}
	if g.local {
		fmt.Fprintln(a.stderr, "Use canvas-auth --local before commands in this checkout.")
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
	pos, _, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "status takes no positional arguments"}
	}

	client, _, store, source, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	sess, err := store.Load(ctx)
	if err != nil {
		return err
	}

	var verifiedUser *canvasauth.User
	if verify {
		u, err := client.WhoAmI(ctx)
		if err != nil {
			return err
		}
		verifiedUser = &u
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
	fs.StringVar(&outPath, "out", "", "write bundle atomically to a new 0600 file (refuses overwrite)")
	fs.BoolVar(&unsafeStdout, "unsafe-stdout", false, "explicitly allow writing secret bundle to stdout")
	pos, _, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "bundle takes no positional arguments"}
	}
	if outPath == "" && !unsafeStdout {
		return usageError{msg: "refusing to write secret bundle to stdout without --unsafe-stdout (use --out PATH or pass --unsafe-stdout)"}
	}

	store, source, storeFilePath, err := a.openStore(g)
	if err != nil {
		return err
	}
	protected := protectedStorePaths(source, storeFilePath)
	if outPath != "" && isProtectedByPath(outPath, protected) {
		return usageError{msg: "refusing to overwrite active credentials store file with bundle export"}
	}
	sess, err := store.Load(ctx)
	if err != nil {
		return err
	}
	encoded, err := canvasauth.EncodeBundle(sess)
	if err != nil {
		return err
	}

	if outPath != "" {
		return writeFileAtomic(outPath, writeFileOpts{
			private:        true,
			protectedPaths: protected,
		}, func(w io.Writer) error {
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
	fs.BoolVar(&unsafeStdout, "unsafe-stdout", false, "explicitly allow writing bearer token to stdout")
	pos, _, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "token takes no positional arguments"}
	}
	if !unsafeStdout {
		return usageError{msg: "refusing to write bearer token to stdout without --unsafe-stdout"}
	}

	_, ts, store, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	var snap canvasauth.AuthSnapshot
	if forceRefresh {
		sess, loadErr := store.Load(ctx)
		if loadErr != nil {
			return loadErr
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
	pos, _, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "whoami takes no positional arguments"}
	}
	return a.cmdAPI(ctx, g, []string{"/api/v1/users/self"})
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
	pos, _, err := parseSubcommandFlags(fs, args)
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
	client, _, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}

	if paginateAll {
		var compact bytes.Buffer
		writeLine := func(raw []byte) error {
			compact.Reset()
			if err := json.Compact(&compact, raw); err != nil {
				return errors.New("paginated response body is not valid JSON")
			}
			_, err := fmt.Fprintln(a.stdout, compact.String())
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
		raw, err := a.readStringOrFile(ctx, jsonArg)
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
	return a.writeCompactJSON(rawOut)
}

func (a *app) cmdGraphQL(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("graphql", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var queryArg, varsArg string
	fs.StringVar(&queryArg, "query", "", "GraphQL query string, @filepath, or @- for stdin")
	fs.StringVar(&varsArg, "vars", "", "JSON variables string, @filepath, or @- for stdin")
	pos, _, err := parseSubcommandFlags(fs, args)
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
	query, err := a.readStringOrFile(ctx, queryArg)
	if err != nil {
		return err
	}
	var vars map[string]any
	if varsArg != "" {
		rawVars, err := a.readStringOrFile(ctx, varsArg)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(strings.NewReader(rawVars))
		dec.UseNumber()
		if err := dec.Decode(&vars); err != nil {
			return usageError{msg: "--vars must be a valid JSON object"}
		}
		if vars == nil {
			return usageError{msg: "--vars must be a JSON object, not null"}
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return usageError{msg: "--vars must contain a single JSON object"}
		}
	}

	client, _, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	raw, gqlErr := client.GraphQLRaw(ctx, query, vars)
	var writeErr error
	if len(raw) > 0 {
		writeErr = a.writeCompactJSON(raw)
	}
	if gqlErr != nil {
		return gqlErr
	}
	return writeErr
}

// Indentation can grow quadratically with the depth of an arbitrary Canvas response.
func (a *app) writeCompactJSON(v any) error {
	enc := json.NewEncoder(a.stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// List shortcuts return one array. Keep the original JSON objects so new Canvas
// fields and include[] expansions survive without changing the Go resource types.
func (a *app) writeList(ctx context.Context, g globalOpts, path string, query url.Values) error {
	client, _, _, _, _, err := a.openClient(g)
	if err != nil {
		return err
	}
	for key, values := range query {
		query[key] = slices.DeleteFunc(values, func(s string) bool { return s == "" })
	}
	items, err := canvasauth.Paginate[json.RawMessage](ctx, client, path, query)
	if err != nil {
		return err
	}
	if items == nil {
		items = []json.RawMessage{}
	}
	return a.writeCompactJSON(items)
}

func (a *app) cmdCourses(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("courses", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var state string
	var includes stringSliceFlag
	fs.StringVar(&state, "state", "active", "enrollment_state filter (active, completed, or empty for all)")
	fs.Var(&includes, "include", "include[] fields (repeatable)")
	pos, _, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "courses takes no positional arguments"}
	}
	return a.writeList(ctx, g, "/api/v1/courses", url.Values{
		"enrollment_state": {state},
		"include[]":        includes,
	})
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
	pos, setFlags, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "assignments takes no positional arguments"}
	}
	courseID, err = a.resolveCourseID(courseID, setFlags["course"])
	if err != nil {
		return err
	}
	if courseID <= 0 {
		return usageError{msg: "assignments requires --course <id> (or CANVAS_COURSE_ID)"}
	}
	return a.writeList(ctx, g, fmt.Sprintf("/api/v1/courses/%d/assignments", courseID), url.Values{
		"include[]": includes,
		"bucket":    {bucket},
		"order_by":  {orderBy},
	})
}

func (a *app) cmdModules(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("modules", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID int64
	var includeItems bool
	fs.Int64Var(&courseID, "course", 0, "Canvas course ID")
	fs.BoolVar(&includeItems, "items", true, "include module items")
	pos, setFlags, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "modules takes no positional arguments"}
	}
	courseID, err = a.resolveCourseID(courseID, setFlags["course"])
	if err != nil {
		return err
	}
	if courseID <= 0 {
		return usageError{msg: "modules requires --course <id> (or CANVAS_COURSE_ID)"}
	}
	q := url.Values{}
	if includeItems {
		q.Set("include[]", "items")
	}
	return a.writeList(ctx, g, fmt.Sprintf("/api/v1/courses/%d/modules", courseID), q)
}

func (a *app) cmdFiles(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var courseID int64
	var search, sortBy string
	fs.Int64Var(&courseID, "course", 0, "Canvas course ID")
	fs.StringVar(&search, "search", "", "search_term filter")
	fs.StringVar(&sortBy, "sort", "", "sort field")
	pos, setFlags, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "files takes no positional arguments"}
	}
	courseID, err = a.resolveCourseID(courseID, setFlags["course"])
	if err != nil {
		return err
	}
	if courseID <= 0 {
		return usageError{msg: "files requires --course <id> (or CANVAS_COURSE_ID)"}
	}
	return a.writeList(ctx, g, fmt.Sprintf("/api/v1/courses/%d/files", courseID), url.Values{
		"search_term": {search},
		"sort":        {sortBy},
	})
}

func (a *app) cmdDownload(ctx context.Context, g globalOpts, args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var fileID int64
	var outPath, outDir string
	fs.Int64Var(&fileID, "file", 0, "Canvas file ID")
	fs.StringVar(&outPath, "out", "", "exact output file path (written atomically; refuses overwrite)")
	fs.StringVar(&outDir, "dir", "", "output directory (filename derived safely from Canvas metadata; refuses overwrite)")
	pos, setFlags, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if setFlags["file"] && fileID <= 0 {
		return usageError{msg: "--file must be a positive Canvas file ID"}
	}
	if len(pos) > 1 || (setFlags["file"] && len(pos) > 0) {
		return usageError{msg: "usage: download <file-id> --out <path> | --dir <dir>"}
	}
	if !setFlags["file"] && len(pos) == 1 {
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

	client, _, _, source, storeFilePath, err := a.openClient(g)
	if err != nil {
		return err
	}

	opts := writeFileOpts{
		private:        false,
		protectedPaths: protectedStorePaths(source, storeFilePath),
	}

	var destPath string
	var dlMeta canvasauth.DownloadMeta
	if outDir != "" {
		destPath, err = writeFileInDirDynamic(outDir, opts, func(w io.Writer) (string, error) {
			var dlErr error
			dlMeta, dlErr = client.DownloadFile(ctx, fileID, w)
			if dlErr != nil {
				return "", dlErr
			}
			safeName, nameErr := canvasauth.SanitizeFilename(dlMeta.Filename)
			if nameErr != nil {
				return "", fmt.Errorf("unsafe remote filename: %w", nameErr)
			}
			return safeName, nil
		})
		if err != nil {
			return err
		}
	} else {
		destPath = outPath
		if err := writeFileAtomic(destPath, opts, func(w io.Writer) error {
			var dlErr error
			dlMeta, dlErr = client.DownloadFile(ctx, fileID, w)
			return dlErr
		}); err != nil {
			return err
		}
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
	pos, setFlags, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{msg: "usage: upload [flags] <local-file>"}
	}
	if setFlags["course"] && courseID <= 0 {
		return usageError{msg: "--course must be a positive integer"}
	}
	if setFlags["folder"] && folderID <= 0 {
		return usageError{msg: "--folder must be a positive integer"}
	}
	if setFlags["assignment"] && assignmentID <= 0 {
		return usageError{msg: "--assignment must be a positive integer"}
	}
	if setFlags["init-path"] && strings.TrimSpace(initPath) == "" {
		return usageError{msg: "--init-path must not be empty"}
	}
	localPath := pos[0]

	targetCount := 0
	if setFlags["init-path"] {
		targetCount++
	}
	if selfTarget {
		targetCount++
	}
	if setFlags["folder"] {
		targetCount++
	}
	if setFlags["course"] {
		targetCount++
	}
	if targetCount == 0 {
		courseID, err = a.resolveCourseID(0, false)
		if err != nil {
			return err
		}
		if courseID > 0 {
			targetCount = 1
		}
	}
	if targetCount != 1 {
		return usageError{msg: "upload requires exactly one target: --course, --folder, --self, or --init-path"}
	}
	if setFlags["assignment"] && courseID <= 0 {
		return usageError{msg: "--assignment requires --course (or CANVAS_COURSE_ID)"}
	}

	switch {
	case setFlags["init-path"]:
	case selfTarget:
		initPath = canvasauth.SelfFilesUploadPath()
	case setFlags["folder"]:
		initPath, err = canvasauth.FolderFilesUploadPath(folderID)
	case setFlags["assignment"]:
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

	client, _, _, _, _, err := a.openClient(g)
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
	pos, setFlags, err := parseSubcommandFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usageError{msg: "submit takes no positional arguments"}
	}
	courseID, err = a.resolveCourseID(courseID, setFlags["course"])
	if err != nil {
		return err
	}
	if setFlags["assignment"] && assignmentID <= 0 {
		return usageError{msg: "--assignment must be a positive integer"}
	}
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

	client, _, _, _, _, err := a.openClient(g)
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
		body, readErr := a.readStringOrFile(ctx, textBody)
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

func (a *app) resolveCourseID(flagVal int64, flagExplicit bool) (int64, error) {
	if flagExplicit {
		if flagVal <= 0 {
			return 0, usageError{msg: "--course must be a positive integer"}
		}
		return flagVal, nil
	}
	if raw := strings.TrimSpace(a.getenv("CANVAS_COURSE_ID")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return 0, usageError{msg: fmt.Sprintf("invalid CANVAS_COURSE_ID %q", raw)}
		}
		return id, nil
	}
	return 0, nil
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

func readLineWithContext(ctx context.Context, r io.Reader) (string, error) {
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(r, maxCLIInputBytes+1)).ReadString('\n')
		if len(line) > maxCLIInputBytes {
			ch <- res{err: fmt.Errorf("stdin input exceeds %d byte limit", maxCLIInputBytes)}
			return
		}
		if err != nil && errors.Is(err, io.EOF) {
			err = nil
		}
		ch <- res{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case out := <-ch:
		return out.line, out.err
	}
}

func readAllLimitWithContext(ctx context.Context, r io.Reader, maxBytes int64) ([]byte, error) {
	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
		ch <- res{data: data, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case out := <-ch:
		if out.err != nil {
			return nil, out.err
		}
		if int64(len(out.data)) > maxBytes {
			return nil, fmt.Errorf("stdin input exceeds %d byte limit", maxBytes)
		}
		return out.data, nil
	}
}

func readPrivateSecretFile(path string) (string, error) {
	f, info, err := openRegularFileNoFollow(path, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if info.Size() > maxSecretBytes {
		return "", fmt.Errorf("secret file %q exceeds %d byte limit", path, maxSecretBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxSecretBytes {
		return "", fmt.Errorf("secret file %q exceeds %d byte limit", path, maxSecretBytes)
	}
	sec := strings.TrimSpace(string(data))
	if sec == "" {
		return "", usageError{msg: fmt.Sprintf("secret file %q is empty", path)}
	}
	return sec, nil
}

func (a *app) readStringOrFile(ctx context.Context, val string) (string, error) {
	if !strings.HasPrefix(val, "@") {
		return val, nil
	}
	p := strings.TrimPrefix(val, "@")
	if p == "" {
		return "", usageError{msg: "empty @file path"}
	}
	if p == "-" {
		data, err := readAllLimitWithContext(ctx, a.stdin, maxCLIInputBytes)
		if err != nil {
			return "", err
		}
		return string(data), nil
	}
	f, info, err := openRegularFileNoFollow(p, false)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if info.Size() > maxCLIInputBytes {
		return "", fmt.Errorf("file %q exceeds %d byte limit", p, maxCLIInputBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCLIInputBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxCLIInputBytes {
		return "", fmt.Errorf("file %q exceeds %d byte limit", p, maxCLIInputBytes)
	}
	return string(data), nil
}

func openRegularUploadFile(path string) (*os.File, int64, string, string, error) {
	f, info, err := openRegularFileNoFollow(path, false)
	if err != nil {
		return nil, 0, "", "", err
	}
	base := filepath.Base(path)
	ct := mime.TypeByExtension(filepath.Ext(base))
	if ct == "" {
		ct = "application/octet-stream"
	}
	return f, info.Size(), base, ct, nil
}

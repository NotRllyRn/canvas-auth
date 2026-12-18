package canvasauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Pages returns an iterator yielding each raw JSON page from a paginated Canvas GET endpoint.
// It follows RFC 5988 / RFC 8288 Link: <url>; rel="next" headers while enforcing exact
// same-origin confinement, path traversal checks, canonicalized cycle detection,
// Client.maxPages, and Client.maxTotalBytes.
func (c *Client) Pages(ctx context.Context, path string, query url.Values) iter.Seq2[json.RawMessage, error] {
	return func(yield func(json.RawMessage, error) bool) {
		if err := validateRelativePath(path); err != nil {
			yield(nil, err)
			return
		}

		q := cloneQuery(query)
		if q.Get("per_page") == "" && !pathHasQueryParam(path, "per_page") {
			q.Set("per_page", formatInt64(int64(c.perPage)))
		}

		snap, err := c.acquireSnapshot(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		baseU, err := parseAbsoluteURL(snap.BaseURL, c.allowInsecure)
		if err != nil {
			yield(nil, err)
			return
		}

		nextURL, initialPath, err := buildAPIURL(snap.BaseURL, path, q)
		if err != nil {
			yield(nil, err)
			return
		}
		curU, err := parseAbsoluteURL(nextURL, c.allowInsecure)
		if err != nil {
			yield(nil, err)
			return
		}

		visited := make(map[string]struct{}, 8)
		var totalBytes int64

		for pageNum := 0; pageNum < c.maxPages; pageNum++ {
			visitKey := canonicalURLKey(curU)
			if _, seen := visited[visitKey]; seen {
				yield(nil, errors.New("canvasauth: pagination cycle detected"))
				return
			}
			visited[visitKey] = struct{}{}

			// Refresh token snapshot on subsequent pages so long-running paginations don't
			// expire mid-stream, while requiring the exact same tenant origin.
			if pageNum > 0 {
				freshSnap, snapErr := c.acquireSnapshot(ctx)
				if snapErr != nil {
					yield(nil, snapErr)
					return
				}
				if freshSnap.BaseURL != snap.BaseURL {
					yield(nil, errors.New("canvasauth: session origin changed during pagination"))
					return
				}
				snap = freshSnap
			}

			// Always report caller's initialPath in errors (never untrusted server Link paths).
			resp, err := c.doCanvasURL(ctx, http.MethodGet, nextURL, initialPath, snap, "", nil, true, false)
			if err != nil {
				yield(nil, err)
				return
			}
			remaining := c.maxTotalBytes - totalBytes
			pageLimit := min(c.maxResponseBytes, remaining)
			raw, rawCount, readErr := readBoundedJSONWithLimit(resp.Body, pageLimit)
			linkHeaders := append([]string(nil), resp.Header.Values("Link")...)
			_ = resp.Body.Close()

			if readErr != nil {
				yield(nil, readErr)
				return
			}
			totalBytes += rawCount

			if !yield(json.RawMessage(raw), nil) {
				return
			}

			nextRaw, hasNext, err := parseNextLink(linkHeaders)
			if err != nil {
				yield(nil, err)
				return
			}
			if !hasNext {
				return
			}

			resolved, err := resolveSafeNextLink(curU, baseU, nextRaw, c.allowInsecure)
			if err != nil {
				yield(nil, err)
				return
			}
			curU = resolved
			nextURL = resolved.String()
		}

		yield(nil, fmt.Errorf("canvasauth: pagination exceeded max page limit (%d)", c.maxPages))
	}
}

// Paginate fetches all pages from a paginated Canvas GET endpoint returning JSON arrays
// and stream-decodes elements into a flat slice of T, bounded by Client.maxTotalBytes and Client.maxPaginateItems.
func Paginate[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	if c == nil {
		return nil, errors.New("canvasauth: nil client")
	}
	var all []T
	for page, err := range c.Pages(ctx, path, query) {
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(page))
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("canvasauth: failed to decode paginated page")
		}
		delim, ok := tok.(json.Delim)
		if !ok || delim != '[' {
			return nil, errors.New("canvasauth: paginated page is not a JSON array")
		}
		for dec.More() {
			if len(all) >= c.maxPaginateItems {
				return nil, fmt.Errorf("canvasauth: pagination exceeded max item limit (%d)", c.maxPaginateItems)
			}
			var item T
			if err := dec.Decode(&item); err != nil {
				return nil, errors.New("canvasauth: failed to decode paginated item")
			}
			all = append(all, item)
		}
		if _, err := dec.Token(); err != nil {
			return nil, errors.New("canvasauth: malformed paginated JSON array")
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, errors.New("canvasauth: trailing data after paginated JSON array")
		}
	}
	return all, nil
}

func pathHasQueryParam(relPath, key string) bool {
	u, err := url.Parse(relPath)
	if err != nil {
		return false
	}
	return u.Query().Has(key)
}

// canonicalURLKey builds a normalized key for cycle detection so reordered query parameters
// pointing to the same page are detected as a cycle without altering the URL sent to Canvas.
func canonicalURLKey(u *url.URL) string {
	scheme := asciiLower(u.Scheme)
	host := normalizeHostPort(scheme, u.Host)
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return scheme + "://" + host + u.EscapedPath() + "?" + u.RawQuery
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	b.WriteString(host)
	b.WriteString(u.EscapedPath())
	if len(keys) > 0 {
		b.WriteByte('?')
		first := true
		for _, k := range keys {
			for _, v := range q[k] {
				if !first {
					b.WriteByte('&')
				}
				first = false
				b.WriteString(url.QueryEscape(k))
				b.WriteByte('=')
				b.WriteString(url.QueryEscape(v))
			}
		}
	}
	return b.String()
}

// resolveSafeNextLink resolves a Link rel="next" target against currentURL and enforces
// exact same-origin confinement, HTTPS (unless test allowInsecure), ASCII host, /api/ prefix,
// and rejection of raw or percent-encoded dot-segment traversals.
func resolveSafeNextLink(currentURL, baseU *url.URL, nextRaw string, allowInsecure bool) (*url.URL, error) {
	if currentURL == nil || baseU == nil {
		return nil, errors.New("canvasauth: missing base URL for pagination")
	}
	nextRaw = strings.TrimSpace(nextRaw)
	if nextRaw == "" {
		return nil, errors.New("canvasauth: empty pagination next link")
	}
	ref, err := url.Parse(nextRaw)
	if err != nil {
		return nil, errors.New("canvasauth: malformed pagination next link")
	}
	if ref.User != nil {
		return nil, errors.New("canvasauth: pagination next link must not contain userinfo")
	}
	// Reject raw or percent-encoded dot segments BEFORE ResolveReference can normalize them away.
	if hasUnsafePathSegments(ref.EscapedPath()) {
		return nil, errors.New("canvasauth: pagination Link with unsafe path traversal rejected")
	}
	resolved := currentURL.ResolveReference(ref)
	if resolved.User != nil {
		return nil, errors.New("canvasauth: pagination next link must not contain userinfo")
	}
	resolved.Fragment = ""
	if _, err := parseAbsoluteURL(resolved.String(), allowInsecure); err != nil {
		return nil, errors.New("canvasauth: invalid pagination next link")
	}
	if !sameOriginURL(resolved, baseU) {
		return nil, errors.New("canvasauth: cross-origin pagination Link rejected")
	}
	if hasUnsafePathSegments(resolved.EscapedPath()) {
		return nil, errors.New("canvasauth: pagination Link with unsafe path traversal rejected")
	}
	if !strings.HasPrefix(resolved.Path, "/api/") {
		return nil, errors.New("canvasauth: pagination Link outside /api/ path rejected")
	}
	return resolved, nil
}

// parseNextLink parses RFC 8288 Link headers without splitting on commas inside
// angle-bracketed URIs (<...>) or quoted parameter values ("...").
// Entries specifying an anchor parameter are ignored, and only the first rel parameter per entry applies.
func parseNextLink(headers []string) (nextURL string, found bool, err error) {
	for _, h := range headers {
		entries, parseErr := splitLinkHeader(h)
		if parseErr != nil {
			return "", false, parseErr
		}
		for _, entry := range entries {
			target, rels, ok := parseLinkEntry(entry)
			if !ok {
				continue
			}
			for _, rel := range rels {
				if strings.EqualFold(rel, "next") {
					return target, true, nil
				}
			}
		}
	}
	return "", false, nil
}

func splitLinkHeader(h string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inAngles := false
	inQuotes := false
	escaped := false

	for i := 0; i < len(h); i++ {
		ch := h[i]
		if inAngles {
			if ch == '>' {
				inAngles = false
			}
			cur.WriteByte(ch)
			continue
		}
		if inQuotes {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inQuotes = false
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '<':
			inAngles = true
			cur.WriteByte(ch)
		case '"':
			inQuotes = true
			cur.WriteByte(ch)
		case ',':
			if s := strings.TrimSpace(cur.String()); s != "" {
				parts = append(parts, s)
			}
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	if inAngles || inQuotes {
		return nil, errors.New("canvasauth: unterminated Link header")
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		parts = append(parts, s)
	}
	return parts, nil
}

func parseLinkEntry(entry string) (target string, rels []string, ok bool) {
	entry = strings.TrimSpace(entry)
	if !strings.HasPrefix(entry, "<") {
		return "", nil, false
	}
	end := strings.IndexByte(entry, '>')
	if end <= 1 {
		return "", nil, false
	}
	target = strings.TrimSpace(entry[1:end])
	rest := strings.TrimSpace(entry[end+1:])
	if rest == "" {
		return target, nil, true
	}

	params := splitSemicolonParams(rest)
	seenRel := false
	for _, p := range params {
		k, v, hasEq := strings.Cut(p, "=")
		if !hasEq {
			continue
		}
		key := strings.TrimSpace(k)
		if strings.EqualFold(key, "anchor") {
			// RFC 8288 §3.2: ignore entries with an unsupported anchor context.
			return "", nil, false
		}
		if !strings.EqualFold(key, "rel") {
			continue
		}
		if seenRel {
			// RFC 8288 §3.3: only the first rel parameter applies.
			continue
		}
		seenRel = true
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		rels = strings.Fields(v)
	}
	return target, rels, true
}

func splitSemicolonParams(s string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuotes {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inQuotes = false
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '"':
			inQuotes = true
			cur.WriteByte(ch)
		case ';':
			if p := strings.TrimSpace(cur.String()); p != "" {
				out = append(out, p)
			}
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	if p := strings.TrimSpace(cur.String()); p != "" {
		out = append(out, p)
	}
	return out
}

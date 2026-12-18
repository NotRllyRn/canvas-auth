package canvasauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strings"
)

// Pages returns an iterator yielding each raw JSON page from a paginated Canvas GET endpoint.
// It follows RFC 5988 / RFC 8288 Link: <url>; rel="next" headers while enforcing exact
// same-origin confinement, cycle detection, and Client.maxPages.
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
		baseU, err := parseAbsoluteURL(snap.baseURL, c.allowInsecure)
		if err != nil {
			yield(nil, err)
			return
		}

		nextURL, cleanPath, err := buildAPIURL(snap.baseURL, path, q)
		if err != nil {
			yield(nil, err)
			return
		}

		visited := make(map[string]struct{}, 8)
		for pageNum := 0; pageNum < c.maxPages; pageNum++ {
			if _, seen := visited[nextURL]; seen {
				yield(nil, errors.New("canvasauth: pagination cycle detected"))
				return
			}
			visited[nextURL] = struct{}{}

			// Refresh token snapshot on subsequent pages so long-running paginations don't
			// expire mid-stream, while requiring the same tenant origin.
			if pageNum > 0 {
				freshSnap, snapErr := c.acquireSnapshot(ctx)
				if snapErr != nil {
					yield(nil, snapErr)
					return
				}
				if freshSnap.baseURL != snap.baseURL {
					yield(nil, errors.New("canvasauth: session origin changed during pagination"))
					return
				}
				snap = freshSnap
			}

			resp, err := c.doCanvasURL(ctx, http.MethodGet, nextURL, cleanPath, snap, "", nil, true)
			if err != nil {
				yield(nil, err)
				return
			}
			raw, readErr := c.readBoundedJSON(resp.Body)
			linkHeaders := append([]string(nil), resp.Header.Values("Link")...)
			reqURL := resp.Request.URL
			_ = resp.Body.Close()

			if readErr != nil {
				yield(nil, readErr)
				return
			}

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

			resolved, err := resolveSafeNextLink(reqURL, baseU, nextRaw, c.allowInsecure)
			if err != nil {
				yield(nil, err)
				return
			}
			nextURL = resolved.String()
			cleanPath = resolved.Path
		}

		yield(nil, fmt.Errorf("canvasauth: pagination exceeded max page limit (%d)", c.maxPages))
	}
}

// Paginate fetches all pages from a paginated Canvas GET endpoint returning JSON arrays
// and unmarshals all elements into a flat slice of T.
func Paginate[T any](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	if c == nil {
		return nil, errors.New("canvasauth: nil client")
	}
	var all []T
	for page, err := range c.Pages(ctx, path, query) {
		if err != nil {
			return nil, err
		}
		var items []T
		if err := json.Unmarshal(page, &items); err != nil {
			return nil, fmt.Errorf("canvasauth: decode paginated page: %w", err)
		}
		all = append(all, items...)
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

// resolveSafeNextLink resolves a Link rel="next" target against currentURL and enforces
// exact same-origin confinement, HTTPS (unless test allowInsecure), ASCII host, and /api/ prefix.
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
	if !strings.HasPrefix(resolved.Path, "/api/") {
		return nil, errors.New("canvasauth: pagination Link outside /api/ path rejected")
	}
	return resolved, nil
}

// parseNextLink parses RFC 5988 / RFC 8288 Link headers without splitting on commas inside
// angle-bracketed URIs (<...>) or quoted parameter values ("...").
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
	for _, p := range params {
		k, v, hasEq := strings.Cut(p, "=")
		if !hasEq {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(k), "rel") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		rels = append(rels, strings.Fields(v)...)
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

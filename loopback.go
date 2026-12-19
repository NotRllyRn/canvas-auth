package canvasauth

import (
	"errors"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// LoopbackAddress returns the IPv4 listener address for a registered OAuth
// callback with a fixed, unprivileged port and an explicit, unescaped path.
func LoopbackAddress(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err == nil && raw == "http://"+u.Host+u.Path && len(u.Path) > 1 &&
		u.Path == u.EscapedPath() && path.Clean(u.Path) == strings.TrimSuffix(u.Path, "/") {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err == nil && port >= 1024 && u.Host == "127.0.0.1:"+strconv.FormatUint(port, 10) {
			return u.Host, nil
		}
	}
	return "", errors.New("expected a redirect URI like http://127.0.0.1:8765/callback (port 1024-65535, no escapes, query or fragment)")
}

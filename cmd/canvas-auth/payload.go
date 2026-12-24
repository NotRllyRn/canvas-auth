package main

import (
	"bufio"
	"io"
	"strings"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

// FileStore writes at most 1 MiB. Allow room for its base64 bundle, too.
const maxBundleInput = 2 << 20

// Check positional arguments, --flag=value, @file and KEY=VALUE uniformly.
// Never include a rejected argument in the diagnostic.
func checkArguments(args []string) error {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			_, arg, _ = strings.Cut(arg, "=")
		}
		_, field, _ := strings.Cut(arg, "=")
		if canvasauth.IsCredentialBundle(strings.TrimPrefix(arg, "@")) || canvasauth.IsCredentialBundle(field) {
			return usageError{msg: "keep credentials out of arguments. Use CANVAS_AUTH_BUNDLE as a secret"}
		}
	}
	return nil
}

func rejectBundle(value string) error {
	if canvasauth.IsCredentialBundle(value) {
		return usageError{msg: "refusing to send Canvas credentials as content"}
	}
	return nil
}

// Read independently of the stream position. Ordinary binary uploads need
// only a prefix check, and large attachments go straight to streaming.
func checkUploadPayload(f io.ReaderAt, size int64) error {
	if size > maxBundleInput {
		return nil
	}
	r := bufio.NewReader(io.NewSectionReader(f, 0, size))
	head, err := r.Peek(int(min(size, 64)))
	if err != nil {
		return err
	}
	if prefix := strings.TrimSpace(string(head)); len(prefix) > 0 && prefix[0] != '{' && prefix[0] != 'e' {
		return nil
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return rejectBundle(string(data))
}

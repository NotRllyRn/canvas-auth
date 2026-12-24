package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestOfflineHelp(t *testing.T) {
	t.Chdir(t.TempDir())
	a := newDefaultApp()
	a.getenv = func(string) string { return "" }
	a.defaultStoreFn = func() (string, error) { t.Fatal("help opened the credential store"); return "", nil }
	var out, stderr bytes.Buffer
	a.stdout, a.stderr = &out, &stderr
	for _, cmd := range []string{"login", "status", "api", "graphql", "download", "upload", "submit", "token", "bundle"} {
		t.Run(cmd, func(t *testing.T) {
			var topic string
			for _, args := range [][]string{{"help", cmd}, {cmd, "--help"}, {"--local", cmd, "-h"}} {
				out.Reset()
				stderr.Reset()
				if code := a.run(t.Context(), args); code != exitOK || stderr.Len() != 0 || !strings.Contains(out.String(), "canvas-auth "+cmd) || !strings.Contains(out.String(), "--") {
					t.Fatalf("missing offline help for %v, exit %d", args, code)
				}
				if topic != "" && topic != out.String() {
					t.Fatal("help forms disagree")
				}
				topic = out.String()
			}
		})
	}
	if a.run(t.Context(), []string{"help", "missing"}) != exitUsage {
		t.Error("unknown topic accepted")
	}
}

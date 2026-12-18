package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

func TestAssignments(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v1/courses/42/assignments" ||
			r.Header.Get("Authorization") != "Bearer fixture" || r.URL.Query().Get("include[]") != "submission" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("page") == "2" {
			fmt.Fprint(w, `[{"name":"Final","due_at":null,"submission":null}]`)
			return
		}
		w.Header().Set("Link", `</api/v1/courses/42/assignments?page=2&include%5B%5D=submission>; rel="next"`)
		fmt.Fprint(w, `[{"name":"Quiz","due_at":"2026-01-01T00:00:00Z","submission":{"score":0}}]`)
	}))
	defer server.Close()

	store := canvasauth.NewMemoryStore(canvasauth.Session{
		BaseURL: server.URL,
		Token:   canvasauth.Token{AccessToken: "fixture"},
	})
	ts, err := canvasauth.NewTokenSource(canvasauth.TokenSourceConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	client, err := canvasauth.NewClient(canvasauth.ClientConfig{TokenSource: ts, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	items, err := assignments(t.Context(), client, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Name != "Quiz" || items[0].DueAt == nil ||
		items[0].Submission == nil || items[0].Submission.Score == nil || *items[0].Submission.Score != 0 ||
		items[1].Name != "Final" || items[1].DueAt != nil || items[1].Submission != nil {
		t.Fatal("expected a zero score and an ungraded assignment across two pages")
	}
}

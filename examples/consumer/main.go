// This standalone Go module reads assignments using the public canvas-auth API.
package main

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"
	"time"

	canvasauth "github.com/NotRllyRn/canvas-auth"
)

type Assignment struct {
	Name       string     `json:"name"`
	DueAt      *time.Time `json:"due_at"`
	Submission *struct {
		Score *float64 `json:"score"`
	} `json:"submission"`
}

func assignments(ctx context.Context, client *canvasauth.Client, courseID int64) ([]Assignment, error) {
	path := fmt.Sprintf("/api/v1/courses/%d/assignments", courseID)
	query := url.Values{"include[]": {"submission"}}
	return canvasauth.Paginate[Assignment](ctx, client, path, query)
}

func main() {
	id, err := strconv.ParseInt(os.Getenv("CANVAS_COURSE_ID"), 10, 64)
	if err != nil || id <= 0 {
		log.Fatal("set CANVAS_COURSE_ID to a positive course ID")
	}
	ts, err := canvasauth.NewTokenSource(canvasauth.TokenSourceConfig{
		Store: canvasauth.NewEnvStore(nil),
	})
	if err != nil {
		log.Fatal(err)
	}
	client, err := canvasauth.NewClient(canvasauth.ClientConfig{TokenSource: ts})
	if err != nil {
		log.Fatal(err)
	}
	items, err := assignments(context.Background(), client, id)
	if err != nil {
		log.Fatal(err)
	}
	graded := 0
	for _, item := range items {
		if item.Submission != nil && item.Submission.Score != nil {
			graded++
		}
	}
	fmt.Printf("%d assignments, %d with a score\n", len(items), graded)
}

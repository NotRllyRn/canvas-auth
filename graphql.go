package canvasauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// GraphQLErrorItem represents one error entry returned in a Canvas GraphQL response.
type GraphQLErrorItem struct {
	Message string `json:"message"`
	Path    []any  `json:"path,omitempty"`
}

// GraphQLError is returned when Canvas responds to /api/graphql with one or more errors
// (including HTTP 200 responses with partial data).
type GraphQLError struct {
	Errors    []GraphQLErrorItem
	Data      json.RawMessage
	RequestID string
}

func (e *GraphQLError) Error() string {
	var b strings.Builder
	b.WriteString("canvasauth: graphql error")
	if len(e.Errors) > 0 && e.Errors[0].Message != "" {
		b.WriteString(": ")
		b.WriteString(sanitizeMessage(e.Errors[0].Message))
		if len(e.Errors) > 1 {
			fmt.Fprintf(&b, " (+%d more)", len(e.Errors)-1)
		}
	}
	if e.RequestID != "" {
		fmt.Fprintf(&b, " (request_id=%s)", e.RequestID)
	}
	return b.String()
}

type graphqlRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables,omitempty"`
}

type graphqlEnvelope struct {
	Data   json.RawMessage    `json:"data"`
	Errors []GraphQLErrorItem `json:"errors"`
}

// GraphQLRaw executes a GraphQL operation against /api/graphql and returns the raw
// response envelope ("data" and "errors"). If GraphQL errors are present (even on HTTP 200),
// both the raw envelope and a *GraphQLError are returned.
func (c *Client) GraphQLRaw(ctx context.Context, query string, variables map[string]any) (json.RawMessage, error) {
	if strings.TrimSpace(query) == "" {
		return nil, errors.New("canvasauth: graphql query is required")
	}
	payload, err := json.Marshal(graphqlRequest{
		Query:     query,
		Variables: variables,
	})
	if err != nil {
		return nil, fmt.Errorf("canvasauth: encode graphql request: %w", err)
	}

	resp, err := c.DoRaw(ctx, http.MethodPost, "/api/graphql", nil, "application/json", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	reqID := requestIDFromHeader(resp.Header)
	raw, readErr := c.readBoundedJSON(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}

	var env graphqlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("canvasauth: decode graphql response: %w", err)
	}
	if len(env.Errors) > 0 {
		return json.RawMessage(raw), &GraphQLError{
			Errors:    env.Errors,
			Data:      env.Data,
			RequestID: reqID,
		}
	}
	return json.RawMessage(raw), nil
}

// GraphQL executes a GraphQL operation against /api/graphql and decodes the "data" field into dst.
// When Canvas returns GraphQL errors (including HTTP 200 with partial data), dst is still populated
// if "data" is non-null, and a *GraphQLError is returned.
func (c *Client) GraphQL(ctx context.Context, query string, variables map[string]any, dst any) error {
	raw, gqlErr := c.GraphQLRaw(ctx, query, variables)
	if raw == nil {
		return gqlErr
	}
	var env graphqlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("canvasauth: decode graphql envelope: %w", err)
	}
	if dst != nil && len(env.Data) > 0 && !bytes.Equal(bytes.TrimSpace(env.Data), []byte("null")) {
		if err := json.Unmarshal(env.Data, dst); err != nil {
			if gqlErr != nil {
				return gqlErr
			}
			return fmt.Errorf("canvasauth: decode graphql data: %w", err)
		}
	}
	return gqlErr
}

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
// (including HTTP 200 or 4xx responses carrying a GraphQL error envelope).
// Error() returns a fixed non-secret summary; callers may inspect Errors and Data explicitly.
type GraphQLError struct {
	StatusCode int
	Errors     []GraphQLErrorItem
	Data       json.RawMessage
	RequestID  string
}

func (e *GraphQLError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "canvasauth: graphql returned %d error(s)", len(e.Errors))
	if e.StatusCode != 0 && e.StatusCode != http.StatusOK {
		fmt.Fprintf(&b, " (HTTP %d)", e.StatusCode)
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
// response envelope ("data" and "errors"). If GraphQL errors are present (on HTTP 200
// or on non-2xx responses carrying a GraphQL error envelope), both the raw envelope
// and a *GraphQLError are returned.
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

	snap, err := c.acquireSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	fullURL, cleanPath, err := buildAPIURL(snap.BaseURL, "/api/graphql", nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.doCanvasURL(ctx, http.MethodPost, fullURL, cleanPath, snap, "application/json", bytes.NewReader(payload), false, true)
	if err != nil {
		return nil, err
	}
	reqID := requestIDFromHeader(resp.Header)
	statusCode := resp.StatusCode

	readLimit := c.maxResponseBytes
	if statusCode < 200 || statusCode >= 300 {
		readLimit = min(c.maxResponseBytes, maxDiagnosticBodyBytes)
	}
	raw, readErr := readBoundedJSONWithLimit(resp.Body, readLimit)
	_ = resp.Body.Close()

	if statusCode < 200 || statusCode >= 300 {
		// Check if non-2xx (e.g. HTTP 400) returned a structured GraphQL error envelope.
		if readErr == nil && len(raw) > 0 {
			var env graphqlEnvelope
			if json.Unmarshal(raw, &env) == nil && len(env.Errors) > 0 {
				return json.RawMessage(raw), &GraphQLError{
					StatusCode: statusCode,
					Errors:     env.Errors,
					Data:       env.Data,
					RequestID:  reqID,
				}
			}
		}
		return nil, newFixedAPIError(http.MethodPost, cleanPath, resp)
	}
	if readErr != nil {
		return nil, readErr
	}

	var env graphqlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("canvasauth: decode graphql response: %w", err)
	}
	if len(env.Errors) > 0 {
		return json.RawMessage(raw), &GraphQLError{
			StatusCode: statusCode,
			Errors:     env.Errors,
			Data:       env.Data,
			RequestID:  reqID,
		}
	}
	return json.RawMessage(raw), nil
}

// GraphQL executes a GraphQL operation against /api/graphql and decodes the "data" field into dst.
// When Canvas returns GraphQL errors (including partial data), dst is populated if "data" is non-null;
// if decoding partial data also fails, both errors are joined so errors.As still matches *GraphQLError.
func (c *Client) GraphQL(ctx context.Context, query string, variables map[string]any, dst any) error {
	raw, gqlErr := c.GraphQLRaw(ctx, query, variables)
	if raw == nil {
		return gqlErr
	}
	var env graphqlEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		decodeErr := fmt.Errorf("canvasauth: decode graphql envelope: %w", err)
		if gqlErr != nil {
			return errors.Join(gqlErr, decodeErr)
		}
		return decodeErr
	}
	if dst != nil && len(env.Data) > 0 && !bytes.Equal(bytes.TrimSpace(env.Data), []byte("null")) {
		if err := json.Unmarshal(env.Data, dst); err != nil {
			decodeErr := fmt.Errorf("canvasauth: decode graphql data: %w", err)
			if gqlErr != nil {
				return errors.Join(gqlErr, decodeErr)
			}
			return decodeErr
		}
	}
	return gqlErr
}

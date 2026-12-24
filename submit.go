package canvasauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	SubmissionOnlineUpload    = "online_upload"
	SubmissionOnlineTextEntry = "online_text_entry"
	SubmissionOnlineURL       = "online_url"
)

// Submission represents a Canvas assignment submission.
type Submission struct {
	ID             int64      `json:"id"`
	AssignmentID   int64      `json:"assignment_id,omitempty"`
	UserID         int64      `json:"user_id,omitempty"`
	Attempt        int        `json:"attempt,omitempty"`
	WorkflowState  string     `json:"workflow_state,omitempty"`
	SubmissionType string     `json:"submission_type,omitempty"`
	Score          *float64   `json:"score,omitempty"`
	Grade          string     `json:"grade,omitempty"`
	SubmittedAt    *time.Time `json:"submitted_at,omitempty"`
	Late           bool       `json:"late,omitempty"`
	Missing        bool       `json:"missing,omitempty"`
	Body           string     `json:"body,omitempty"`
	URL            string     `json:"url,omitempty"`
	Attachments    []File     `json:"attachments,omitempty"`
}

// SubmitRequest configures SubmitAssignment.
type SubmitRequest struct {
	SubmissionType string
	FileIDs        []int64 // required for SubmissionOnlineUpload
	Body           string  // required for SubmissionOnlineTextEntry
	URL            string  // required for SubmissionOnlineURL
	Comment        string  // optional submission comment
}

// SubmitAssignment creates an assignment submission on Canvas.
// Submissions are non-idempotent POST writes and are never automatically retried on 401 or timeout.
func (c *Client) SubmitAssignment(ctx context.Context, courseID, assignmentID int64, req SubmitRequest) (Submission, error) {
	return c.submitAssignmentPinned(ctx, courseID, assignmentID, req, &AuthSnapshot{})
}

func (c *Client) submitAssignmentPinned(ctx context.Context, courseID, assignmentID int64, req SubmitRequest, snap *AuthSnapshot) (Submission, error) {
	if courseID <= 0 || assignmentID <= 0 {
		return Submission{}, errors.New("canvasauth: courseID and assignmentID must be positive")
	}

	form := url.Values{}
	subType := strings.TrimSpace(req.SubmissionType)
	switch subType {
	case SubmissionOnlineUpload:
		if len(req.FileIDs) == 0 {
			return Submission{}, errors.New("canvasauth: FileIDs is required for online_upload submission")
		}
		form.Set("submission[submission_type]", SubmissionOnlineUpload)
		for _, id := range req.FileIDs {
			if id <= 0 {
				return Submission{}, errors.New("canvasauth: submission file IDs must be positive")
			}
			form.Add("submission[file_ids][]", strconv.FormatInt(id, 10))
		}
	case SubmissionOnlineTextEntry:
		if strings.TrimSpace(req.Body) == "" {
			return Submission{}, errors.New("canvasauth: Body is required for online_text_entry submission")
		}
		form.Set("submission[submission_type]", SubmissionOnlineTextEntry)
		form.Set("submission[body]", req.Body)
	case SubmissionOnlineURL:
		if _, err := parseAbsoluteURL(req.URL, true); err != nil {
			return Submission{}, errors.New("canvasauth: valid http/https URL is required for online_url submission")
		}
		form.Set("submission[submission_type]", SubmissionOnlineURL)
		form.Set("submission[url]", strings.TrimSpace(req.URL))
	default:
		return Submission{}, errors.New("canvasauth: unsupported submission_type")
	}

	if strings.TrimSpace(req.Comment) != "" {
		form.Set("comment[text_comment]", req.Comment)
	}

	if err := c.updateSnapshot(ctx, snap); err != nil {
		return Submission{}, err
	}
	path := fmt.Sprintf("/api/v1/courses/%d/assignments/%d/submissions", courseID, assignmentID)
	fullURL, cleanPath, err := buildAPIURL(snap.BaseURL, path, nil)
	if err != nil {
		return Submission{}, err
	}

	resp, err := c.doCanvasURL(ctx, http.MethodPost, fullURL, cleanPath, snap, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()), false)
	if err != nil {
		return Submission{}, err
	}
	raw, _, readErr := c.readBoundedJSON(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return Submission{}, readErr
	}
	var sub Submission
	if err := json.Unmarshal(raw, &sub); err != nil {
		return Submission{}, errors.New("canvasauth: failed to decode submission response")
	}
	return sub, nil
}

// UploadAndSubmitFiles uploads each file to the assignment's submission upload endpoint
// and then submits all resulting file IDs in one online_upload submission, pinning the
// entire multi-step operation to the exact same Canvas origin and account identity.
// Any files already uploaded before a failure are returned alongside the error so callers
// can reuse their IDs without re-uploading.
func (c *Client) UploadAndSubmitFiles(ctx context.Context, courseID, assignmentID int64, files []UploadRequest, comment string) (Submission, []File, error) {
	if len(files) == 0 {
		return Submission{}, nil, errors.New("canvasauth: at least one file is required")
	}
	initPath, err := SubmissionFilesUploadPath(courseID, assignmentID)
	if err != nil {
		return Submission{}, nil, err
	}
	var snap AuthSnapshot
	uploaded := make([]File, 0, len(files))
	ids := make([]int64, 0, len(files))
	for _, fReq := range files {
		fReq.InitPath = initPath
		f, err := c.uploadPinned(ctx, fReq, &snap)
		if err != nil {
			return Submission{}, uploaded, err
		}
		uploaded = append(uploaded, f)
		ids = append(ids, f.ID)
	}

	sub, err := c.submitAssignmentPinned(ctx, courseID, assignmentID, SubmitRequest{
		SubmissionType: SubmissionOnlineUpload,
		FileIDs:        ids,
		Comment:        comment,
	}, &snap)
	if err != nil {
		return Submission{}, uploaded, err
	}
	return sub, uploaded, nil
}

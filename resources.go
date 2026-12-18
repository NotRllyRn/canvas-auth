package canvasauth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// User represents a Canvas user profile returned by /api/v1/users/self.
type User struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	ShortName    string `json:"short_name,omitempty"`
	SortableName string `json:"sortable_name,omitempty"`
	LoginID      string `json:"login_id,omitempty"`
	Email        string `json:"email,omitempty"`
}

// Course represents a Canvas course.
type Course struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	CourseCode    string     `json:"course_code,omitempty"`
	WorkflowState string     `json:"workflow_state,omitempty"`
	TermID        int64      `json:"enrollment_term_id,omitempty"`
	StartAt       *time.Time `json:"start_at,omitempty"`
	EndAt         *time.Time `json:"end_at,omitempty"`
	SyllabusBody  string     `json:"syllabus_body,omitempty"`
}

// Assignment represents a Canvas course assignment.
type Assignment struct {
	ID              int64      `json:"id"`
	CourseID        int64      `json:"course_id,omitempty"`
	Name            string     `json:"name"`
	Description     string     `json:"description,omitempty"`
	DueAt           *time.Time `json:"due_at,omitempty"`
	UnlockAt        *time.Time `json:"unlock_at,omitempty"`
	LockAt          *time.Time `json:"lock_at,omitempty"`
	PointsPossible  *float64   `json:"points_possible,omitempty"`
	SubmissionTypes []string   `json:"submission_types,omitempty"`
	HTMLURL         string     `json:"html_url,omitempty"`
	Published       bool       `json:"published,omitempty"`
}

// Module represents a Canvas course module.
type Module struct {
	ID         int64        `json:"id"`
	Name       string       `json:"name"`
	Position   int          `json:"position,omitempty"`
	State      string       `json:"state,omitempty"`
	ItemsCount int          `json:"items_count,omitempty"`
	Items      []ModuleItem `json:"items,omitempty"`
}

// ModuleItem represents an item inside a Canvas module.
type ModuleItem struct {
	ID        int64  `json:"id"`
	ModuleID  int64  `json:"module_id,omitempty"`
	Position  int    `json:"position,omitempty"`
	Title     string `json:"title"`
	Type      string `json:"type"`
	ContentID int64  `json:"content_id,omitempty"`
	PageURL   string `json:"page_url,omitempty"`
	HTMLURL   string `json:"html_url,omitempty"`
	APIURL    string `json:"url,omitempty"`
	External  string `json:"external_url,omitempty"`
}

// File represents a Canvas file object.
type File struct {
	ID          int64      `json:"id"`
	FolderID    int64      `json:"folder_id,omitempty"`
	DisplayName string     `json:"display_name"`
	Filename    string     `json:"filename,omitempty"`
	ContentType string     `json:"content-type,omitempty"`
	URL         string     `json:"url,omitempty"`
	Size        int64      `json:"size,omitempty"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
	Locked      bool       `json:"locked,omitempty"`
}

// Folder represents a Canvas course or user folder.
type Folder struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	FullName   string `json:"full_name,omitempty"`
	ParentID   int64  `json:"parent_folder_id,omitempty"`
	FilesCount int    `json:"files_count,omitempty"`
}

// Page represents a Canvas wiki page.
type Page struct {
	PageID    int64      `json:"page_id,omitempty"`
	URL       string     `json:"url"`
	Title     string     `json:"title"`
	Body      string     `json:"body,omitempty"`
	Published bool       `json:"published,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// DiscussionTopic represents a Canvas announcement or discussion topic.
type DiscussionTopic struct {
	ID          int64      `json:"id"`
	Title       string     `json:"title"`
	Message     string     `json:"message,omitempty"`
	PostedAt    *time.Time `json:"posted_at,omitempty"`
	HTMLURL     string     `json:"html_url,omitempty"`
	ContextCode string     `json:"context_code,omitempty"`
}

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

// CoursesOptions filters ListCourses. Only fields defined on Course are decoded.
// Use Paginate with your own type for other include[] expansions.
type CoursesOptions struct {
	EnrollmentState string   // e.g. "active", "completed"
	Include         []string // e.g. "syllabus_body"
}

// AssignmentsOptions filters ListAssignments. Only fields defined on Assignment are decoded.
// Use Paginate with your own type for other include[] expansions, such as submission.
type AssignmentsOptions struct {
	Include []string
	Bucket  string // e.g. "upcoming", "undated", "overdue", "future"
	OrderBy string // e.g. "due_at", "position", "name"
}

// FilesOptions filters ListFiles.
type FilesOptions struct {
	SearchTerm   string
	ContentTypes []string
	Sort         string
}

// WhoAmI returns the currently authenticated Canvas user.
func (c *Client) WhoAmI(ctx context.Context) (User, error) {
	var u User
	if err := c.GetJSON(ctx, "/api/v1/users/self", nil, &u); err != nil {
		return User{}, err
	}
	return u, nil
}

// ListCourses returns all paginated courses visible to the authenticated user.
func (c *Client) ListCourses(ctx context.Context, opts CoursesOptions) ([]Course, error) {
	q := url.Values{}
	if opts.EnrollmentState != "" {
		q.Set("enrollment_state", opts.EnrollmentState)
	}
	for _, inc := range opts.Include {
		if inc != "" {
			q.Add("include[]", inc)
		}
	}
	return Paginate[Course](ctx, c, "/api/v1/courses", q)
}

// GetCourse fetches a single course by ID.
func (c *Client) GetCourse(ctx context.Context, courseID int64, include ...string) (Course, error) {
	if courseID <= 0 {
		return Course{}, errors.New("canvasauth: courseID must be positive")
	}
	q := url.Values{}
	for _, inc := range include {
		if inc != "" {
			q.Add("include[]", inc)
		}
	}
	var course Course
	if err := c.GetJSON(ctx, fmt.Sprintf("/api/v1/courses/%d", courseID), q, &course); err != nil {
		return Course{}, err
	}
	return course, nil
}

// ListAssignments returns all paginated assignments in a course.
func (c *Client) ListAssignments(ctx context.Context, courseID int64, opts AssignmentsOptions) ([]Assignment, error) {
	if courseID <= 0 {
		return nil, errors.New("canvasauth: courseID must be positive")
	}
	q := url.Values{}
	for _, inc := range opts.Include {
		if inc != "" {
			q.Add("include[]", inc)
		}
	}
	if opts.Bucket != "" {
		q.Set("bucket", opts.Bucket)
	}
	if opts.OrderBy != "" {
		q.Set("order_by", opts.OrderBy)
	}
	return Paginate[Assignment](ctx, c, fmt.Sprintf("/api/v1/courses/%d/assignments", courseID), q)
}

// GetAssignment fetches a single assignment by courseID and assignmentID.
func (c *Client) GetAssignment(ctx context.Context, courseID, assignmentID int64) (Assignment, error) {
	if courseID <= 0 || assignmentID <= 0 {
		return Assignment{}, errors.New("canvasauth: courseID and assignmentID must be positive")
	}
	var a Assignment
	if err := c.GetJSON(ctx, fmt.Sprintf("/api/v1/courses/%d/assignments/%d", courseID, assignmentID), nil, &a); err != nil {
		return Assignment{}, err
	}
	return a, nil
}

// ListModules returns all paginated modules in a course.
func (c *Client) ListModules(ctx context.Context, courseID int64, includeItems bool) ([]Module, error) {
	if courseID <= 0 {
		return nil, errors.New("canvasauth: courseID must be positive")
	}
	q := url.Values{}
	if includeItems {
		q.Add("include[]", "items")
	}
	return Paginate[Module](ctx, c, fmt.Sprintf("/api/v1/courses/%d/modules", courseID), q)
}

// ListModuleItems returns all paginated items inside a specific course module.
func (c *Client) ListModuleItems(ctx context.Context, courseID, moduleID int64) ([]ModuleItem, error) {
	if courseID <= 0 || moduleID <= 0 {
		return nil, errors.New("canvasauth: courseID and moduleID must be positive")
	}
	return Paginate[ModuleItem](ctx, c, fmt.Sprintf("/api/v1/courses/%d/modules/%d/items", courseID, moduleID), nil)
}

// ListFiles returns all paginated files in a course.
func (c *Client) ListFiles(ctx context.Context, courseID int64, opts FilesOptions) ([]File, error) {
	if courseID <= 0 {
		return nil, errors.New("canvasauth: courseID must be positive")
	}
	q := url.Values{}
	if opts.SearchTerm != "" {
		q.Set("search_term", opts.SearchTerm)
	}
	for _, ct := range opts.ContentTypes {
		if ct != "" {
			q.Add("content_types[]", ct)
		}
	}
	if opts.Sort != "" {
		q.Set("sort", opts.Sort)
	}
	return Paginate[File](ctx, c, fmt.Sprintf("/api/v1/courses/%d/files", courseID), q)
}

// GetFile fetches metadata (including temporary download URL) for a Canvas file ID.
func (c *Client) GetFile(ctx context.Context, fileID int64) (File, error) {
	if fileID <= 0 {
		return File{}, errors.New("canvasauth: fileID must be positive")
	}
	var f File
	if err := c.GetJSON(ctx, fmt.Sprintf("/api/v1/files/%d", fileID), nil, &f); err != nil {
		return File{}, err
	}
	return f, nil
}

// ListFolders returns all paginated folders in a course.
func (c *Client) ListFolders(ctx context.Context, courseID int64) ([]Folder, error) {
	if courseID <= 0 {
		return nil, errors.New("canvasauth: courseID must be positive")
	}
	return Paginate[Folder](ctx, c, fmt.Sprintf("/api/v1/courses/%d/folders", courseID), nil)
}

// ListPages returns all paginated wiki pages in a course.
func (c *Client) ListPages(ctx context.Context, courseID int64) ([]Page, error) {
	if courseID <= 0 {
		return nil, errors.New("canvasauth: courseID must be positive")
	}
	return Paginate[Page](ctx, c, fmt.Sprintf("/api/v1/courses/%d/pages", courseID), nil)
}

// GetPage fetches a single wiki page by slug or ID.
func (c *Client) GetPage(ctx context.Context, courseID int64, slugOrID string) (Page, error) {
	if courseID <= 0 {
		return Page{}, errors.New("canvasauth: courseID must be positive")
	}
	slugOrID = strings.TrimSpace(slugOrID)
	if err := validatePathSegment(slugOrID, "page slug or ID"); err != nil {
		return Page{}, err
	}
	var p Page
	path := fmt.Sprintf("/api/v1/courses/%d/pages/%s", courseID, url.PathEscape(slugOrID))
	if err := c.GetJSON(ctx, path, nil, &p); err != nil {
		return Page{}, err
	}
	return p, nil
}

// ListAnnouncements returns announcements across one or more course IDs.
func (c *Client) ListAnnouncements(ctx context.Context, courseIDs ...int64) ([]DiscussionTopic, error) {
	if len(courseIDs) == 0 {
		return nil, errors.New("canvasauth: at least one courseID is required")
	}
	q := url.Values{}
	for _, id := range courseIDs {
		if id <= 0 {
			return nil, errors.New("canvasauth: courseID must be positive")
		}
		q.Add("context_codes[]", fmt.Sprintf("course_%d", id))
	}
	return Paginate[DiscussionTopic](ctx, c, "/api/v1/announcements", q)
}

// ListDiscussions returns all discussion topics in a course.
func (c *Client) ListDiscussions(ctx context.Context, courseID int64) ([]DiscussionTopic, error) {
	if courseID <= 0 {
		return nil, errors.New("canvasauth: courseID must be positive")
	}
	return Paginate[DiscussionTopic](ctx, c, fmt.Sprintf("/api/v1/courses/%d/discussion_topics", courseID), nil)
}

// GetSubmission fetches a user's submission for an assignment (use "self" for the current user).
func (c *Client) GetSubmission(ctx context.Context, courseID, assignmentID int64, userID string) (Submission, error) {
	if courseID <= 0 || assignmentID <= 0 {
		return Submission{}, errors.New("canvasauth: courseID and assignmentID must be positive")
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		userID = "self"
	}
	if err := validatePathSegment(userID, "userID"); err != nil {
		return Submission{}, err
	}
	var s Submission
	path := fmt.Sprintf("/api/v1/courses/%d/assignments/%d/submissions/%s", courseID, assignmentID, url.PathEscape(userID))
	if err := c.GetJSON(ctx, path, nil, &s); err != nil {
		return Submission{}, err
	}
	return s, nil
}

func validatePathSegment(seg, label string) error {
	if seg == "" {
		return fmt.Errorf("canvasauth: %s is required", label)
	}
	if seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\") {
		return fmt.Errorf("canvasauth: %s contains unsafe path characters", label)
	}
	if decoded, err := url.PathUnescape(seg); err != nil || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\") {
		return fmt.Errorf("canvasauth: %s contains unsafe encoded path characters", label)
	}
	return nil
}

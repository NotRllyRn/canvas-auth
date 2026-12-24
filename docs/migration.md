# Moving to generic Canvas reads

## CLI

Use these commands with your usual global flags. Replace the example course ID `42` with your own. Supply the ID in the path even if `CANVAS_COURSE_ID` is set. Upload and submit still support that variable.

| Former command            | Replacement                                                                      |
| ------------------------- | -------------------------------------------------------------------------------- |
| `whoami`                  | `canvas-auth api GET /api/v1/users/self`                                         |
| `courses`                 | `canvas-auth api GET /api/v1/courses --query enrollment_state=active --all`      |
| `assignments --course 42` | `canvas-auth api GET /api/v1/courses/42/assignments --all`                       |
| `modules --course 42`     | `canvas-auth api GET /api/v1/courses/42/modules --query 'include[]=items' --all` |
| `files --course 42`       | `canvas-auth api GET /api/v1/courses/42/files --all`                             |

Omit the enrollment filter for all courses or the items query for modules alone. Replace each `--include term` with `--query 'include[]=term'`. Use `--query key=value` for the remaining filters. The flags `--state`, `--order-by` and `--search` map to `enrollment_state`, `order_by` and `search_term`. The keys `bucket` and `sort` keep their names.

**Output changes.** The four list commands returned one array. `api --all` streams JSON Lines. Empty lists produce no lines. A later page can fail after earlier output has been written. Check the exit code before using the result or replacing saved state. The CLI stream keeps the page and byte limits.

To collect an array in Go, use `Paginate[json.RawMessage]`. This also caps the number of items. After a successful call, replace a nil result with `[]json.RawMessage{}` before marshaling if you need `[]` for an empty list. A nil slice encodes as `null`.

## Go

Replace list methods with `canvasauth.Paginate[T](ctx, client, path, query)` and single reads with `client.GetJSON(ctx, path, query, &result)`. Use `url.Values` for filters or `nil` for none. Go's former `ListCourses` applied no default enrollment filter.

| Removed method                     | Path under `/api/v1`                                   | Query keys                                           |
| ---------------------------------- | ------------------------------------------------------ | ---------------------------------------------------- |
| `WhoAmI`                           | `/users/self`                                          |                                                      |
| `ListCourses`, `GetCourse`         | `/courses`, `/courses/42`                              | `include[]`, list also accepts `enrollment_state`    |
| `ListAssignments`, `GetAssignment` | `/courses/42/assignments`, `/courses/42/assignments/7` | `include[]`, `bucket`, `order_by` on the list        |
| `ListModules`, `ListModuleItems`   | `/courses/42/modules`, `/courses/42/modules/8/items`   | `include[]=items` on modules                         |
| `ListFiles`, `GetFile`             | `/courses/42/files`, `/files/9`                        | `search_term`, `content_types[]`, `sort` on the list |
| `ListFolders`                      | `/courses/42/folders`                                  |                                                      |
| `ListPages`, `GetPage`             | `/courses/42/pages`, `/courses/42/pages/week-one`      |                                                      |
| `ListAnnouncements`                | `/announcements`                                       | Repeat `context_codes[]=course_42` for each course   |
| `ListDiscussions`                  | `/courses/42/discussion_topics`                        |                                                      |
| `GetSubmission`                    | `/courses/42/assignments/7/submissions/self`           | Use `self` explicitly or supply a user ID            |

Validate numeric IDs as positive before formatting. For a variable page slug or user ID, call `canvasauth.EscapePathSegment` on the raw value and handle the error before appending it. Keep the route itself under your control.

Define the fields you read as in the [consumer example](../examples/consumer/main.go). This replaces `User`, `Course`, `Assignment`, `Module`, `ModuleItem`, `Folder`, `Page` and `DiscussionTopic`. Query keys replace `CoursesOptions`, `AssignmentsOptions` and `FilesOptions`. `File` and `Submission` remain available for transfers and submissions.

## Token sources

Use `SnapshotTokenSource` in place of `TokenSource`. Prefer the client for authenticated requests. If you manage tokens directly, replace `Token` with `Snapshot` and `RefreshAfter401` with `RefreshSnapshotAfter401`. Keep the access token, origin and identity from the same snapshot together. Never log the token. For the old read-only `BaseURL` lookup, use `Store.Load` and `canvasauth.NormalizeHTTPSOrigin(session.BaseURL)`. A snapshot can trigger refresh.

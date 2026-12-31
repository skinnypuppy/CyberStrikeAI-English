package project

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func sanitizeWorkspacePathSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	s = strings.ReplaceAll(s, string(filepath.Separator), "-")
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, "\\", "-")
	s = strings.ReplaceAll(s, "..", "__")
	if len(s) > 180 {
		s = s[:180]
	}
	return s
}

// WorkspaceRootDir returns the relative workspace root for downloads and local analysis.
// Project-bound sessions share projects/<id>/; otherwise conversations/<id>/.
func WorkspaceRootDir(configuredBase, projectID, conversationID string) string {
	base := strings.TrimSpace(configuredBase)
	if base == "" {
		base = filepath.Join("tmp", "workspace")
	}
	if pid := strings.TrimSpace(projectID); pid != "" {
		return filepath.Join(base, "projects", sanitizeWorkspacePathSegment(pid))
	}
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		conv = "default"
	}
	return filepath.Join(base, "conversations", sanitizeWorkspacePathSegment(conv))
}

// EnsureWorkspace creates the workspace directory and returns its absolute path.
func EnsureWorkspace(root string) (string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return "", fmt.Errorf("workspace abs: %w", err)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return "", fmt.Errorf("workspace mkdir: %w", err)
	}
	return abs, nil
}

// BuildWorkspaceBlock instructs the agent to use the session workspace instead of /tmp.
func BuildWorkspaceBlock(absPath string) string {
	absPath = strings.TrimSpace(absPath)
	if absPath == "" {
		return ""
	}
	return fmt.Sprintf(`## Session workspace (downloads and local analysis)

**You must use the following directory** to save curl/wget downloaded files, temporary HTML/JS, and the search scope of read_file/glob/grep:
`+"`%s`"+`

- This directory is shared by sessions bound to the same project; after restart or reopening a conversation, always check for existing results first. Successful scripts and dependencies are saved under `+"`artifacts/`"+`, and registered with `+"`upsert_project_fact(category=note, fact_key=artifact/<name>)`"+` recording relative paths, invocation methods, and verification evidence.
- **Do not** use the system `+"`/tmp`"+` or other global temporary directories (multi-project/multi-session will mix leftover files).
- Download example: `+"`curl -o '%s/page.html' 'https://target/'`"+`; when exec-ing, you can set `+"`workdir`"+` to that directory.
- Before reading downloaded products or temporary analysis files, use glob/grep/read_file **limited to this directory**; do not blindly search in `+"`/tmp`"+`.
- When the user asks about "current directory", "project root directory", or application files, understand them as the service process current working directory; do not mistake empty session workspace directory for project root directory.`, absPath, absPath)
}

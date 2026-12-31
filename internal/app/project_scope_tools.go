package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"cyberstrike-ai/internal/project"

	"go.uber.org/zap"
)

type projectScopeToolView struct {
	ProjectID           string                    `json:"project_id"`
	Name                string                    `json:"name"`
	Description         string                    `json:"description,omitempty"`
	Status              string                    `json:"status"`
	BoundToConversation bool                      `json:"bound_to_conversation"`
	Targets             []string                  `json:"targets"`
	Exclude             []string                  `json:"exclude"`
	Notes               string                    `json:"notes,omitempty"`
	Constraints         []project.ScopeConstraint `json:"constraints,omitempty"`
	NoiseProfile        string                    `json:"noise_profile,omitempty"`
	StrictTargets       bool                      `json:"strict_targets"`
	ValidScopeJSON      bool                      `json:"valid_scope_json"`
	RawScopeJSON        string                    `json:"raw_scope_json,omitempty"`
	FormattedScope      string                    `json:"formatted_scope,omitempty"`
	AssetCount          int                       `json:"asset_count"`
	FactCount           int                       `json:"fact_count"`
}

func buildProjectScopeToolView(ctx context.Context, db *database.DB, proj *database.Project, bound bool, syncAssets bool) projectScopeToolView {
	parsed := project.ParseProjectScope(proj.ScopeJSON)
	targets := parsed.Targets
	if targets == nil {
		targets = []string{}
	}
	exclude := parsed.Exclude
	if exclude == nil {
		exclude = []string{}
	}
	if syncAssets && proj.Status != database.ProjectStatusArchived && strings.TrimSpace(proj.ScopeJSON) != "" {
		syncProjectScopeAssetsFromToolCtx(ctx, db, proj.ID, bound)
	}
	assetCount := 0
	if _, total, err := db.ListAssets(1, 0, database.AssetListFilter{ProjectID: proj.ID}, assetAccessOnly(ctx, "asset:read")); err == nil {
		assetCount = total
	}
	factCount, _ := db.CountSharedProjectFacts(proj.ID)
	return projectScopeToolView{
		ProjectID:           proj.ID,
		Name:                truncateRunes(proj.Name, 200),
		Description:         truncateRunes(proj.Description, 1000),
		Status:              proj.Status,
		BoundToConversation: bound,
		Targets:             targets,
		Exclude:             exclude,
		Notes:               truncateRunes(parsed.Notes, 2000),
		Constraints:         parsed.Constraints,
		NoiseProfile:        parsed.NoiseProfile,
		StrictTargets:       parsed.StrictTargets,
		ValidScopeJSON:      parsed.ValidJSON,
		RawScopeJSON:        truncateRunes(strings.TrimSpace(proj.ScopeJSON), 4000),
		FormattedScope:      strings.TrimSpace(project.BuildScopeBlock(proj)),
		AssetCount:          assetCount,
		FactCount:           factCount,
	}
}

func syncProjectScopeAssetsFromToolCtx(ctx context.Context, db *database.DB, projectID string, projectScoped bool) {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return
	}
	principal, hasPrincipal := authctx.PrincipalFromContext(ctx)
	if !hasPrincipal {
		_, _ = db.SyncProjectPrecipitatedAssets(projectID, "", true)
		return
	}
	if !principal.HasPermission("asset:write") {
		return
	}
	if !projectScoped {
		if !principal.HasPermission("project:read") || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("project:read"), "project", projectID) {
			return
		}
	}
	_, _ = db.SyncProjectPrecipitatedAssets(projectID, principal.UserID, principal.ScopeFor("asset:write") == database.RBACScopeAll)
}

func resolveBoundProjectIDForTool(db *database.DB, ctx context.Context) (string, error) {
	if pid := strings.TrimSpace(mcp.MCPProjectIDFromContext(ctx)); pid != "" {
		return pid, nil
	}
	convID := mcpAuthorizationConversationID(ctx)
	if convID == "" || db == nil {
		return "", nil
	}
	pid, err := db.GetConversationProjectID(convID)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(pid), nil
}

// registerProjectScopeTools 注册项目测试范围（Scope JSON）只读查询工具，不依赖 project.enabled 开关。
func registerProjectScopeTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	if mcpServer == nil || db == nil {
		return
	}

	tool := mcp.Tool{
		Name: builtin.ToolGetProjectScope,
		Description: "Read the test scope in the project settings (Projects > Settings > Scope JSON: targets = target sites/hosts/ranges, exclude = exclusions, notes, constraints = operational constraints, noise_profile = noise tier, strict_targets = allowlist hard gate)." +
			"if the current conversation is bound to a project, the authorized target scope of the bound project is returned without parameters;" +
			"if the current conversation is not bound to a project (e.g. preparing batch tasks, deep assessments, or referring to projects by name), you can pass project_id (a project ID or exact project name) or search to list accessible projects and their Scope JSON targets.",
		ShortDescription: "query the project's test scope (scope JSON: targets/exclusions/notes) and the accessible project list",
		Annotations:      map[string]bool{"readOnlyHint": true},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "optional: project ID (or exact project name). Project-bound conversations may omit it to read the current project automatically; reading across projects is not allowed.",
				},
				"search": map[string]interface{}{
					"type":        "string",
					"description": "optional: when no project is bound, filter the accessible project list by project name, description, or scope keyword.",
				},
				"status": map[string]interface{}{
					"type":        "string",
					"enum":        []string{"active", "archived", "all"},
					"description": "optional: status filter when listing projects; default active.",
				},
				"limit": map[string]interface{}{
					"type":        "integer",
					"description": "optional: max results when listing projects (default 20, max 50).",
				},
			},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		boundID, err := resolveBoundProjectIDForTool(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		reqProject := strings.TrimSpace(strArg(args, "project_id"))

		if boundID != "" {
			proj, getErr := db.GetProject(boundID)
			if getErr != nil || proj == nil {
				return textResult("Error: cannot read the currently bound project", true), nil
			}
			if reqProject != "" && reqProject != boundID && !strings.EqualFold(strings.TrimSpace(proj.Name), reqProject) {
				return textResult(fmt.Sprintf("Error: the current conversation is bound to project %s (%s); cross-project read of %s is not allowed", proj.Name, boundID, reqProject), true), nil
			}
			view := buildProjectScopeToolView(ctx, db, proj, true, true)
			encoded, mErr := json.MarshalIndent(view, "", "  ")
			if mErr != nil {
				return textResult("Error: "+mErr.Error(), true), nil
			}
			return textResult(string(encoded), false), nil
		}

		principal, hasPrincipal := authctx.PrincipalFromContext(ctx)
		userID := ""
		scope := database.RBACScopeAll
		if hasPrincipal {
			userID = principal.UserID
			scope = principal.ScopeFor("project:read")
		}

		if reqProject != "" {
			if proj, getErr := db.GetProject(reqProject); getErr == nil && proj != nil {
				if hasPrincipal && !db.UserCanAccessResource(userID, scope, "project", proj.ID) {
					return textResult("Error: no access to the specified project", true), nil
				}
				view := buildProjectScopeToolView(ctx, db, proj, false, true)
				encoded, mErr := json.MarshalIndent(view, "", "  ")
				if mErr != nil {
					return textResult("Error: "+mErr.Error(), true), nil
				}
				return textResult(string(encoded), false), nil
			}
			// Fallback: resolve exact project name among accessible projects.
			candidates, listErr := db.ListProjectsForAccess("", reqProject, 50, 0, userID, scope)
			if listErr != nil {
				return textResult("Error: "+listErr.Error(), true), nil
			}
			var exact []*database.Project
			for _, p := range candidates {
				if p != nil && strings.EqualFold(strings.TrimSpace(p.Name), reqProject) {
					exact = append(exact, p)
				}
			}
			if len(exact) == 1 {
				view := buildProjectScopeToolView(ctx, db, exact[0], false, true)
				encoded, mErr := json.MarshalIndent(view, "", "  ")
				if mErr != nil {
					return textResult("Error: "+mErr.Error(), true), nil
				}
				return textResult(string(encoded), false), nil
			}
			if len(candidates) == 0 {
				return textResult(fmt.Sprintf("Error: no accessible project found %q", reqProject), true), nil
			}
			views := make([]projectScopeToolView, 0, len(candidates))
			for _, p := range candidates {
				if p != nil {
					views = append(views, buildProjectScopeToolView(ctx, db, p, false, false))
				}
			}
			encoded, mErr := json.MarshalIndent(map[string]interface{}{
				"bound_to_conversation": false,
				"matched_by":            reqProject,
				"total":                 len(views),
				"projects":              views,
			}, "", "  ")
			if mErr != nil {
				return textResult("Error: "+mErr.Error(), true), nil
			}
			return textResult(string(encoded), false), nil
		}

		statusFilter := strings.ToLower(strings.TrimSpace(strArg(args, "status")))
		switch statusFilter {
		case "", "active":
			statusFilter = database.ProjectStatusActive
		case "all":
			statusFilter = ""
		}
		limit := intArg(args, "limit", 20)
		if limit <= 0 {
			limit = 20
		}
		if limit > 50 {
			limit = 50
		}
		search := strings.TrimSpace(strArg(args, "search"))
		projects, listErr := db.ListProjectsForAccess(statusFilter, search, limit, 0, userID, scope)
		if listErr != nil {
			if logger != nil {
				logger.Warn("列出项目测试范围失败", zap.Error(listErr))
			}
			return textResult("Error: "+listErr.Error(), true), nil
		}
		total, _ := db.CountProjectsForAccess(statusFilter, search, userID, scope)
		syncSingle := len(projects) == 1
		views := make([]projectScopeToolView, 0, len(projects))
		for _, p := range projects {
			if p != nil {
				views = append(views, buildProjectScopeToolView(ctx, db, p, false, syncSingle))
			}
		}
		encoded, mErr := json.MarshalIndent(map[string]interface{}{
			"bound_to_conversation": false,
			"total":                 total,
			"projects":              views,
		}, "", "  ")
		if mErr != nil {
			return textResult("Error: "+mErr.Error(), true), nil
		}
		return textResult(string(encoded), false), nil
	})
}

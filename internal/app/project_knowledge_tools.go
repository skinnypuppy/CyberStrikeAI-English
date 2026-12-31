package app

import (
	"context"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"
)

func newProjectKnowledgeLinkResolver(db *database.DB) knowledge.ProjectLinkResolver {
	return func(ctx context.Context, explicitProject string, requireProject bool) (*knowledge.ProjectKnowledgeLinks, error) {
		if db == nil {
			if requireProject {
				return nil, fmt.Errorf("project database not ready")
			}
			return nil, nil
		}
		boundID, err := resolveBoundProjectIDForTool(db, ctx)
		if err != nil {
			if requireProject {
				return nil, err
			}
			return nil, nil
		}

		principal, hasPrincipal := authctx.PrincipalFromContext(ctx)
		userID := ""
		scope := database.RBACScopeAll
		if hasPrincipal {
			if !principal.HasPermission("project:read") {
				if requireProject {
					return nil, fmt.Errorf("no permission to read project")
				}
				return nil, nil
			}
			userID = principal.UserID
			scope = principal.ScopeFor("project:read")
		}

		explicitProject = strings.TrimSpace(explicitProject)
		var proj *database.Project
		bound := false

		if boundID != "" {
			if hasPrincipal && !db.UserCanAccessResource(userID, scope, "project", boundID) {
				if requireProject {
					return nil, fmt.Errorf("no access to the currently bound project")
				}
				return nil, nil
			}
			p, getErr := db.GetProject(boundID)
			if getErr != nil || p == nil {
				if requireProject {
					return nil, fmt.Errorf("cannot read the currently bound project")
				}
				return nil, nil
			}
			if explicitProject != "" && explicitProject != boundID && !strings.EqualFold(strings.TrimSpace(p.Name), explicitProject) {
				return nil, fmt.Errorf("this conversation is already bound to project %s (%s); reading %s across projects is not allowed", p.Name, boundID, explicitProject)
			}
			proj = p
			bound = true
		} else if explicitProject != "" {
			if p, getErr := db.GetProject(explicitProject); getErr == nil && p != nil {
				if hasPrincipal && !db.UserCanAccessResource(userID, scope, "project", p.ID) {
					return nil, fmt.Errorf("no access to the specified project")
				}
				proj = p
			} else {
				candidates, listErr := db.ListProjectsForAccess("", explicitProject, 50, 0, userID, scope)
				if listErr != nil {
					return nil, listErr
				}
				var exact []*database.Project
				for _, c := range candidates {
					if c != nil && strings.EqualFold(strings.TrimSpace(c.Name), explicitProject) {
						exact = append(exact, c)
					}
				}
				if len(exact) == 1 {
					proj = exact[0]
				} else if len(exact) > 1 {
					return nil, fmt.Errorf("multiple projects share the name %q; pass the project ID instead", explicitProject)
				} else {
					return nil, fmt.Errorf("no accessible project found: %q", explicitProject)
				}
			}
		} else {
			if requireProject {
				return nil, fmt.Errorf("the current conversation is not bound to a project; pass project_id or set project_only to false")
			}
			return nil, nil
		}

		pk, err := db.GetProjectKnowledge(proj.ID)
		if err != nil {
			return nil, err
		}
		return &knowledge.ProjectKnowledgeLinks{
			ProjectID:           proj.ID,
			ProjectName:         proj.Name,
			BoundToConversation: bound,
			Categories:          pk.Categories,
			PinnedItemIDs:       pk.PinnedItemIDs,
		}, nil
	}
}

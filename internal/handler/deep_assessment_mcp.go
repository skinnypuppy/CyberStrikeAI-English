package handler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// RegisterDeepAssessmentMCPTools registers main-chat / MCP tools for listing, reviewing,
// creating, and steering/reopening deep assessments with fail-closed RBAC checks.
func RegisterDeepAssessmentMCPTools(mcpServer *mcp.Server, h *AgentHandler, logger *zap.Logger) {
	if mcpServer == nil || h == nil || logger == nil {
		return
	}

	rejectWorkerRecursion := func(ctx context.Context) error {
		if h.db == nil {
			return nil
		}
		if convID := strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx)); convID != "" {
			if _, inAssessment, err := h.db.AssessmentIDForConversation(convID); err == nil && inAssessment {
				return fmt.Errorf("recursive orchestration of other deep assessments inside a deep-assessment worker session is forbidden")
			}
		}
		return nil
	}

	// 1. deep_assessment_list
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentList,
		Description:      "Paginated list of the deep assessment tasks the current account may read (status, planning rounds, token usage, and pending-check counts). Call only when the user mentions deep assessment progress, task lists, or retrospectives.",
		ShortDescription: "list deep assessment tasks",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status":   map[string]interface{}{"type": "string", "description": "status filter (optional): draft, running, paused, waiting_progress, stopped_no_yield, completed, cancelled"},
				"keyword":  map[string]interface{}{"type": "string", "description": "search by name or ID"},
				"archived": map[string]interface{}{"type": "boolean", "description": "view archived assessments (default false)"},
				"limit":    map[string]interface{}{"type": "integer", "description": "count (1..50, default 20)"},
				"offset":   map[string]interface{}{"type": "integer", "description": "pagination offset (default 0)"},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:read") {
			return batchMCPTextResult("missing assessments:read permission", true), nil
		}
		if h.deepAssessments == nil {
			return batchMCPTextResult("deep assessment engine not initialized", true), nil
		}
		limit := int(mcpArgFloat(args, "limit"))
		if limit <= 0 || limit > 50 {
			limit = 20
		}
		offset := max(0, int(mcpArgFloat(args, "offset")))
		archived, _ := args["archived"].(bool)
		list, err := h.deepAssessments.Store.List(principal.UserID, principal.ScopeFor("assessments:read"), mcpArgString(args, "status"), mcpArgString(args, "keyword"), limit+1, offset, archived)
		if err != nil {
			return batchMCPTextResult(fmt.Sprintf("failed to read deep assessment list: %v", err), true), nil
		}
		hasMore := len(list) > limit
		if hasMore {
			list = list[:limit]
		}
		return batchMCPJSONResult(map[string]interface{}{
			"tasks":       list,
			"offset":      offset,
			"next_offset": offset + len(list),
			"has_more":    hasMore,
		})
	})

	// 2. deep_assessment_review (read-only comprehensive task review)
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentReview,
		Description:      "Read-only review of the specified deep assessment's full progress, intent queue summary, hypothesis and exploit-capability dual ledger, coverage gaps, per-item acceptance matrix, and linked vulnerability statistics (strictly honors current user permissions; never starts or modifies tasks).",
		ShortDescription: "read-only review of deep assessment progress and outputs",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"assessment_id": map[string]interface{}{"type": "string", "description": "deep assessment task ID"},
				"step_offset":   map[string]interface{}{"type": "integer", "description": "intent pagination offset (default 0)"},
			},
			"required": []string{"assessment_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:read") {
			return batchMCPTextResult("missing assessments:read permission", true), nil
		}
		id := mcpArgString(args, "assessment_id")
		if id == "" || h.db == nil || !h.db.UserCanAccessResource(principal.UserID, principal.ScopeFor("assessments:read"), "deep_assessment", id) {
			return batchMCPTextResult("deep assessment does not exist or no permission to read", true), nil
		}
		t, err := h.deepAssessments.Store.Get(id)
		if err != nil {
			return batchMCPTextResult("failed to read deep assessment: "+err.Error(), true), nil
		}
		stepOffset := max(0, int(mcpArgFloat(args, "step_offset")))
		intents := intentPage(t, "", stepOffset)
		hyps, _ := h.deepAssessments.Store.ListHypotheses(id, "", 0, 20)
		caps, _ := h.deepAssessments.Store.ListCapabilities(id, "", 0, 20)
		cov, _ := h.deepAssessments.Store.Coverage(id)
		matrix, _ := h.deepAssessments.Store.AcceptanceMatrix(t)

		out := map[string]interface{}{
			"id":                t.ID,
			"name":              t.Name,
			"status":            t.Status,
			"revision":          t.Revision,
			"objective":         t.Objective,
			"scope":             t.Scope,
			"criteria":          t.Criteria,
			"strategy":          deepassessment.Clip(t.Strategy, 2000),
			"summary":           deepassessment.Clip(t.Summary, 2000),
			"rounds":            t.Rounds,
			"tokens_used":       t.TokensUsed,
			"concurrency":       t.Concurrency,
			"capability_policy": t.CapabilityPolicy,
			"proxy_mode":        t.ProxyMode,
			"no_yield_minutes":  t.NoYieldMinutes,
			"intents":           intents,
			"hypotheses":        hyps,
			"capabilities":      caps,
			"coverage_counts":   cov.Counts,
			"coverage_gaps":     cov.Gaps,
			"acceptance":        matrix,
			"stall_diagnostic":  t.StallDiagnostic(),
		}
		if principal.HasPermission("vulnerability:read") {
			access := database.RBACListAccess{UserID: principal.UserID, Scope: principal.ScopeFor("vulnerability:read")}
			distinct, raw, _ := h.db.CountDistinctAssessmentFindings(id, "", access)
			cases, _ := h.db.ListAssessmentCases(id, access)
			out["findings_distinct_total"] = distinct
			out["findings_raw_total"] = raw
			out["finding_cases"] = cases
		}
		return batchMCPJSONResult(out)
	})

	// 3. deep_assessment_create
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentCreate,
		Description:      "Create a new deep assessment task (supports target, exclusions, line-by-line acceptance criteria, concurrency, capability ledger mode, no-yield cut-off, and agent mode; with auto_start=true it starts immediately).",
		ShortDescription: "create deep assessment task",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":                  map[string]interface{}{"type": "string", "description": "task name"},
				"objective":             map[string]interface{}{"type": "string", "description": "assessment target (required)"},
				"scope":                 map[string]interface{}{"type": "string", "description": "additional limits and exclusions"},
				"criteria":              map[string]interface{}{"type": "string", "description": "acceptance criteria (one per line recommended; leave empty to inherit the objective)"},
				"project_id":            map[string]interface{}{"type": "string", "description": "optional: linked project ID"},
				"source_assessment_ids": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "optional: read-only list of historical source deep-assessment IDs inheriting the exploration graph and facts"},
				"language":              map[string]interface{}{"type": "string", "enum": []string{"zh-CN", "en-US", "ru-RU", "ar-SA"}, "description": "optional: output language (the language of prompts and exploration graph text); leave empty to keep the historical default"},
				"concurrency":           map[string]interface{}{"type": "integer", "description": "worker concurrency (1..16, default 2)"},
				"capability_policy":     map[string]interface{}{"type": "string", "enum": []string{"shadow", "strict"}, "description": "capability ledger gating policy (default shadow)"},
				"no_yield_minutes":      map[string]interface{}{"type": "integer", "description": "optional no-result cut-off minutes (0 disables)"},
				"proxy_mode":            map[string]interface{}{"type": "string", "enum": []string{"inherit", "direct", "fixed", "pool"}, "description": "task-level HTTP egress proxy mode"},
				"proxy_url":             map[string]interface{}{"type": "string", "description": "proxy address when proxy_mode=fixed"},
				"auto_start":            map[string]interface{}{"type": "boolean", "description": "start execution immediately after creation (default false saves a draft)"},
			},
			"required": []string{"objective"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if err := rejectWorkerRecursion(ctx); err != nil {
			return batchMCPTextResult(err.Error(), true), nil
		}
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:write") {
			return batchMCPTextResult("missing assessments:write permission", true), nil
		}
		autoStart, _ := args["auto_start"].(bool)
		if autoStart && !principal.HasPermission("agent:execute") {
			return batchMCPTextResult("auto_start requires agent:execute permission", true), nil
		}
		objective := strings.TrimSpace(mcpArgString(args, "objective"))
		if objective == "" {
			return batchMCPTextResult("objective cannot be empty", true), nil
		}
		name := strings.TrimSpace(mcpArgString(args, "name"))
		if name == "" {
			name = deepassessment.Clip(objective, 80)
		}
		projectID, resolveErr := h.resolveMCPToolProjectID(ctx, mcpArgString(args, "project_id"), "project:read", false)
		if resolveErr != nil {
			return batchMCPTextResult(resolveErr.Error(), true), nil
		}
		if projectID != "" {
			if !principal.HasPermission("project:read") || !h.db.UserCanAccessResource(principal.UserID, principal.ScopeFor("project:read"), "project", projectID) {
				return batchMCPTextResult("no access to the specified project", true), nil
			}
		}
		var sourceIDs []string
		if rawList, ok := args["source_assessment_ids"].([]interface{}); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					sourceIDs = append(sourceIDs, strings.TrimSpace(s))
				}
			}
		}
		if len(sourceIDs) > 0 {
			if err := h.validateSourceAssessmentAccess(principal.UserID, principal.ScopeFor("assessments:read"), principal.HasPermission("assessments:read"), "", projectID, sourceIDs); err != nil {
				return batchMCPTextResult(err.Error(), true), nil
			}
		}
		conc := int(mcpArgFloat(args, "concurrency"))
		if conc == 0 {
			conc = 2
		}
		criteria := strings.TrimSpace(mcpArgString(args, "criteria"))
		languageRaw := strings.TrimSpace(mcpArgString(args, "language"))
		language := deepassessment.NormalizeLanguage(languageRaw)
		if languageRaw != "" && language == "" {
			return batchMCPTextResult("unsupported output language (options: zh-CN, en-US, ru-RU, ar-SA)", true), nil
		}
		mode := ""
		if criteria == "" {
			criteria = objective
		} else if criteria != objective {
			mode = deepassessment.AcceptanceModePerItem
		}
		proxyMode := strings.ToLower(strings.TrimSpace(mcpArgString(args, "proxy_mode")))
		if proxyMode == "inherit" {
			proxyMode = ""
		}
		var proxyPol *config.ProxyConfig
		if proxyMode == "fixed" {
			proxyPol = &config.ProxyConfig{Mode: "fixed", URL: strings.TrimSpace(mcpArgString(args, "proxy_url"))}
		}
		now := time.Now().UTC()
		t := &deepassessment.Task{
			ID:                  uuid.NewString(),
			OwnerID:             principal.UserID,
			ExecutorID:          principal.UserID,
			ProjectID:           projectID,
			SourceAssessmentIDs: deepassessment.NormalizeSourceAssessmentIDs("", sourceIDs),
			Name:                name,
			Objective:           objective,
			Scope:               strings.TrimSpace(mcpArgString(args, "scope")),
			Criteria:            criteria,
			Language:            language,
			AcceptanceMode:      mode,
			Concurrency:         conc,
			AutoResume:          true,
			DecomposeGoals:      true,
			CapabilityPolicy:    strings.ToLower(strings.TrimSpace(mcpArgString(args, "capability_policy"))),
			NoYieldMinutes:      int(mcpArgFloat(args, "no_yield_minutes")),
			ProxyMode:           proxyMode,
			ProxyPolicy:         proxyPol,
			Status:              "draft",
			Steps:               []deepassessment.Step{},
			Guidance:            []string{},
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		if err := h.deepAssessments.Store.Create(t); err != nil {
			return batchMCPTextResult("failed to create deep assessment: "+err.Error(), true), nil
		}
		_ = h.syncAssessmentAssets(assessmentActorFromPrincipal(principal), t)
		if autoStart {
			latest, _ := h.deepAssessments.Store.Get(t.ID)
			if latest != nil {
				if err := h.deepAssessments.Start(t.ID, principal.UserID, latest.Revision); err != nil {
					return batchMCPJSONResult(map[string]interface{}{"task_id": t.ID, "status": "draft", "start_error": err.Error()})
				}
				t, _ = h.deepAssessments.Store.Get(t.ID)
			}
		}
		return batchMCPJSONResult(map[string]interface{}{"task_id": t.ID, "name": t.Name, "status": t.Status, "revision": t.Revision})
	})

	// 4. deep_assessment_steer (start/pause/cancel/reopen/resolve_deadlock/guidance/add_intent/set_proxy/set_concurrency)
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolDeepAssessmentSteer,
		Description:      "Control or guide an existing deep assessment task: supports start, pause, cancel, reopen (reopen a completed/stopped assessment in place and append objectives/acceptance items), resolve_deadlock (one-click release of prerequisite deadlocks, withdrawing blocked branches to continue), guidance (supplementary directions), add_intent (directly inject new exploration intents), and runtime_config (hot-modify concurrency, no-yield cut-off, or egress proxy policy).",
		ShortDescription: "control, reopen in place, or hot-tune the deep assessment",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"assessment_id":      map[string]interface{}{"type": "string", "description": "deep assessment task ID"},
				"action":             map[string]interface{}{"type": "string", "enum": []string{"start", "pause", "cancel", "continue_stopped", "reopen", "resolve_deadlock", "guidance", "add_intent", "runtime_config"}, "description": "action"},
				"message":            map[string]interface{}{"type": "string", "description": "supplementary lead/direction description (used by guidance or reopen)"},
				"append_objective":   map[string]interface{}{"type": "string", "description": "new objective appended on reopen"},
				"append_criteria":    map[string]interface{}{"type": "string", "description": "acceptance criteria appended on reopen"},
				"intent_title":       map[string]interface{}{"type": "string", "description": "new intent title injected via add_intent or reopen"},
				"intent_instruction": map[string]interface{}{"type": "string", "description": "the new intent's specific instruction injected via add_intent or reopen"},
				"priority":           map[string]interface{}{"type": "integer", "description": "new intent priority (1..1000; lower is higher priority)"},
				"concurrency":        map[string]interface{}{"type": "integer", "description": "concurrency adjusted in runtime_config (1..16)"},
				"proxy_mode":         map[string]interface{}{"type": "string", "enum": []string{"inherit", "direct", "fixed", "pool"}, "description": "switch the task egress proxy mode in runtime_config"},
				"proxy_url":          map[string]interface{}{"type": "string", "description": "proxy address when proxy_mode=fixed"},
				"no_yield_minutes":   map[string]interface{}{"type": "integer", "description": "adjust the no-result cut-off minutes in runtime_config (0 disables)"},
				"language":           map[string]interface{}{"type": "string", "description": "switch the output language in runtime_config (zh-CN, en-US, ru-RU, ar-SA; an empty string clears it)"},
			},
			"required": []string{"assessment_id", "action"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if err := rejectWorkerRecursion(ctx); err != nil {
			return batchMCPTextResult(err.Error(), true), nil
		}
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || principal.UserID == "" || !principal.HasPermission("assessments:write") {
			return batchMCPTextResult("missing assessments:write permission", true), nil
		}
		id := mcpArgString(args, "assessment_id")
		if id == "" || h.db == nil || !h.db.UserCanAccessResource(principal.UserID, principal.ScopeFor("assessments:write"), "deep_assessment", id) {
			return batchMCPTextResult("deep assessment does not exist or no permission", true), nil
		}
		t, err := h.deepAssessments.Store.Get(id)
		if err != nil {
			return batchMCPTextResult("failed to read assessment: "+err.Error(), true), nil
		}
		action := strings.ToLower(strings.TrimSpace(mcpArgString(args, "action")))
		switch action {
		case "start":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("missing agent:execute permission", true), nil
			}
			err = h.deepAssessments.Start(id, principal.UserID, t.Revision)
		case "continue_stopped":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("missing agent:execute permission", true), nil
			}
			err = h.deepAssessments.ContinueStopped(id, principal.UserID, t.Revision)
		case "resolve_deadlock":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("missing agent:execute permission", true), nil
			}
			_ = h.syncAssessmentAssets(assessmentActorFromPrincipal(principal), t)
			_, _, err = h.deepAssessments.ResolveDeadlock(id, principal.UserID, t.Revision, true)
		case "pause":
			err = h.deepAssessments.Stop(id, t.Revision, false)
		case "cancel":
			err = h.deepAssessments.Stop(id, t.Revision, true)
		case "guidance":
			note := strings.TrimSpace(mcpArgString(args, "message"))
			if note == "" {
				return batchMCPTextResult("guidance requires a message", true), nil
			}
			err = h.deepAssessments.Store.Change(id, "", "guidance", note, func(cur *deepassessment.Task) error {
				if cur.Archived || cur.Status == "completed" || cur.Status == "cancelled" {
					return fmt.Errorf("the current assessment has finished; use action=reopen with added directions to wake it up")
				}
				cur.Guidance = append(cur.Guidance, note)
				return nil
			})
			if err == nil && h.deepAssessmentRuntime != nil {
				h.deepAssessmentRuntime.steer(id, note)
			}
		case "add_intent", "reopen":
			if !principal.HasPermission("agent:execute") {
				return batchMCPTextResult("missing agent:execute permission", true), nil
			}
			var ns *deepassessment.Step
			title := strings.TrimSpace(mcpArgString(args, "intent_title"))
			inst := strings.TrimSpace(mcpArgString(args, "intent_instruction"))
			if action == "add_intent" && (title == "" || inst == "") {
				return batchMCPTextResult("add_intent requires both intent_title and intent_instruction", true), nil
			}
			if title != "" && inst != "" {
				prio := int(mcpArgFloat(args, "priority"))
				if prio <= 0 {
					prio = 50
				}
				ns = &deepassessment.Step{
					ID:          fmt.Sprintf("chat-%d", len(t.Steps)+1),
					Title:       title,
					Instruction: inst,
					Priority:    prio,
					DependsOn:   []string{},
				}
			}
			if action == "add_intent" && deepassessment.Active(t.Status) {
				err = h.deepAssessments.Store.Change(id, "", "intent_added", title, func(cur *deepassessment.Task) error {
					return deepassessment.ApplyProposal(cur, deepassessment.Proposal{
						Strategy: cur.Strategy,
						Summary:  "conversation appended new exploration intent: " + title,
						Steps:    []deepassessment.Step{*ns},
						Question: cur.Question,
					})
				})
			} else {
				err = h.deepAssessments.ReopenTask(id, principal.UserID, t.Revision, deepassessment.ReopenInput{
					AppendObjective: mcpArgString(args, "append_objective"),
					AppendCriteria:  mcpArgString(args, "append_criteria"),
					Guidance:        mcpArgString(args, "message"),
					NewStep:         ns,
					AutoStart:       action == "reopen",
				})
			}
		case "runtime_config":
			var upd deepassessment.RuntimeConfigUpdate
			if _, ok := args["concurrency"]; ok {
				c := int(mcpArgFloat(args, "concurrency"))
				upd.Concurrency = &c
			}
			if _, ok := args["no_yield_minutes"]; ok {
				ny := int(mcpArgFloat(args, "no_yield_minutes"))
				upd.NoYieldMinutes = &ny
			}
			if pm := mcpArgString(args, "proxy_mode"); pm != "" {
				upd.ProxyMode = &pm
				if pm == "fixed" {
					upd.ProxyPolicy = &config.ProxyConfig{Mode: "fixed", URL: strings.TrimSpace(mcpArgString(args, "proxy_url"))}
				}
			}
			if _, ok := args["language"]; ok {
				lang := strings.TrimSpace(mcpArgString(args, "language"))
				upd.Language = &lang
			}
			err = h.deepAssessments.UpdateRuntimeConfig(id, t.Revision, upd)
		default:
			return batchMCPTextResult("unknown operation: "+action, true), nil
		}
		if err != nil {
			return batchMCPTextResult("operation failed: "+err.Error(), true), nil
		}
		updated, _ := h.deepAssessments.Store.Get(id)
		return batchMCPJSONResult(map[string]interface{}{
			"assessment_id": id,
			"status":        updated.Status,
			"revision":      updated.Revision,
			"concurrency":   updated.Concurrency,
			"proxy_mode":    updated.ProxyMode,
			"step_count":    len(updated.Steps),
		})
	})
}

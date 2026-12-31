package handler

import (
	"context"
	"encoding/json"
	"fmt"

	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/evidence"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
)

func (h *OperationsHandler) toolEvidence(ctx context.Context, id string, body bool) (evidence.Record, error) {
	p, ok := authctx.PrincipalFromContext(ctx)
	if !ok || !p.HasPermission("agent:execute") {
		return evidence.Record{}, fmt.Errorf("agent:execute required")
	}
	r, e := h.Store.Get(ctx, id, false)
	if e != nil || r.Kind != "http" {
		return r, fmt.Errorf("HTTP evidence not found")
	}
	allowed := r.OwnerID == p.UserID && r.OwnerID != ""
	if r.ConversationID != "" {
		allowed = p.HasPermission("chat:read") && h.DB.UserCanAccessResource(p.UserID, p.ScopeFor("chat:read"), "conversation", r.ConversationID)
	}
	if r.ConversationID == "" && r.ProjectID != "" {
		allowed = p.HasPermission("project:read") && h.DB.UserCanAccessResource(p.UserID, p.ScopeFor("project:read"), "project", r.ProjectID)
	}
	if !allowed {
		return r, fmt.Errorf("HTTP evidence access denied")
	}
	if body {
		return h.Store.Get(ctx, id, true)
	}
	return r, nil
}
func (h *OperationsHandler) registerEvidenceTools() {
	server := h.Config.mcpServer
	if server == nil {
		return
	}
	cfg := h.Store.Config()
	if !cfg.HTTPEnabled && !cfg.FetchEnabled && !cfg.RecordHTTP && !cfg.Sandbox.EgressMITMEnabled {
		server.UnregisterTool(builtin.ToolSearchHTTPEvidence)
		server.UnregisterTool(builtin.ToolReadHTTPEvidence)
		server.UnregisterTool(builtin.ToolBindHTTPEvidence)
		return
	}
	text := map[string]interface{}{"type": "string"}
	server.RegisterTool(mcp.Tool{
		Name:        builtin.ToolSearchHTTPEvidence,
		Description: "Search recorded HTTP/HTTPS traffic evidence of the current conversation or its project (including http_request, sandbox egress gateway, and HTTPS MITM captures), returning an evidence_id list for reading details (read_http_evidence) or binding to vulnerabilities (bind_http_evidence).",
		Annotations: map[string]bool{"readOnlyHint": true},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query":  map[string]interface{}{"type": "string", "description": "filter by URL, hostname, path, or attribution tag substring"},
				"method": map[string]interface{}{"type": "string", "description": "filter by HTTP method (e.g. GET, POST)"},
				"status": map[string]interface{}{"type": "integer", "description": "filter by response status code (e.g. 200, 500)"},
				"source": map[string]interface{}{"type": "string", "description": "filter by source (e.g. http_request, sandbox_egress_mitm, sandbox_egress_gateway)"},
				"scope":  map[string]interface{}{"type": "string", "enum": []string{"conversation", "project"}, "description": "query scope (defaults to the current conversation; select project to search across the same project's sessions)"},
				"limit":  map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 50, "description": "return count (1-50, default 20)"},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		p, ok := authctx.PrincipalFromContext(ctx)
		if !ok || !p.HasPermission("agent:execute") {
			return nil, fmt.Errorf("agent:execute required")
		}
		convID := mcp.MCPConversationIDFromContext(ctx)
		projID := mcp.MCPProjectIDFromContext(ctx)
		if projID == "" && convID != "" && h.DB != nil {
			projID, _ = h.DB.GetConversationProjectID(convID)
		}
		scope, _ := args["scope"].(string)
		filter := evidence.ListFilter{Kind: "http"}
		if scope == "project" && projID != "" {
			if !p.HasPermission("project:read") || !h.DB.UserCanAccessResource(p.UserID, p.ScopeFor("project:read"), "project", projID) {
				return nil, fmt.Errorf("project read denied")
			}
			filter.ProjectID = projID
		} else if convID != "" {
			if !p.HasPermission("chat:read") || !h.DB.UserCanAccessResource(p.UserID, p.ScopeFor("chat:read"), "conversation", convID) {
				return nil, fmt.Errorf("conversation read denied")
			}
			filter.ConversationID = convID
		} else {
			return nil, fmt.Errorf("missing conversation or project context")
		}
		filter.Query, _ = args["query"].(string)
		filter.Method, _ = args["method"].(string)
		filter.Source, _ = args["source"].(string)
		if st, ok := args["status"].(float64); ok && st > 0 {
			filter.Status = int(st)
		}
		limit := 20
		if lim, ok := args["limit"].(float64); ok && lim >= 1 {
			limit = int(lim)
			if limit > 50 {
				limit = 50
			}
		}
		items, err := h.Store.ListFiltered(ctx, filter, limit, 0)
		if err != nil {
			return nil, err
		}
		hasMore := len(items) > limit
		if hasMore {
			items = items[:limit]
		}
		data, _ := json.Marshal(map[string]interface{}{"items": items, "has_more": hasMore})
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: string(data)}}}, nil
	})
	server.RegisterTool(mcp.Tool{Name: builtin.ToolReadHTTPEvidence, Description: "Read saved HTTP request/response evidence, validated against session permissions; prefer reusing evidence_id to avoid unnecessary replays.", InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"evidence_id": text}, "required": []string{"evidence_id"}}}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id, _ := args["evidence_id"].(string)
		r, e := h.toolEvidence(ctx, id, true)
		if e != nil {
			return nil, e
		}
		r = evidence.Redacted(r)
		data, _ := json.Marshal(map[string]interface{}{"record": r, "request_text": string(r.Payload.Request), "response_text": string(r.Payload.Response)})
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: string(data)}}}, nil
	})
	server.RegisterTool(mcp.Tool{Name: builtin.ToolBindHTTPEvidence, Description: "Link an HTTP evidence_id to a vulnerability in the same project/conversation. role is baseline/proof/verification/supporting; public web material only allows supporting. Verify live first, then record_vulnerability, then bind the original evidence.", InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{"evidence_id": text, "vulnerability_id": text, "role": map[string]interface{}{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": text}, "required": []string{"evidence_id", "vulnerability_id", "role"}}}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id, _ := args["evidence_id"].(string)
		vid, _ := args["vulnerability_id"].(string)
		role, _ := args["role"].(string)
		note, _ := args["note"].(string)
		r, e := h.toolEvidence(ctx, id, false)
		if e != nil {
			return nil, e
		}
		p, _ := authctx.PrincipalFromContext(ctx)
		if !p.HasPermission("vulnerability:write") || !h.DB.UserCanAccessResource(p.UserID, p.ScopeFor("vulnerability:write"), "vulnerability", vid) {
			return nil, fmt.Errorf("vulnerability write denied")
		}
		v, e := h.DB.GetVulnerability(vid)
		if e != nil {
			return nil, e
		}
		if v.Archived || (r.Source == "web_fetch" && role != "supporting") || !((r.ProjectID != "" && r.ProjectID == v.ProjectID) || (r.ConversationID != "" && r.ConversationID == v.ConversationID)) {
			return nil, fmt.Errorf("evidence scope or purpose mismatch")
		}
		if e = h.Store.Bind(ctx, id, vid, role, note); e != nil {
			return nil, e
		}
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "HTTP evidence linked"}}}, nil
	})
}

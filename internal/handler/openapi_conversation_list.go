package handler

import "cyberstrike-ai/internal/conversation/list"

// The project panel uses a different, internal response envelope.
func conversationListOperation() map[string]any {
	query := func(name, description string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "description": description, "schema": schema}
	}
	groups := map[string]any{
		"type": "array",
		"items": map[string]any{
			"type": "object", "required": []string{"projectId", "total"},
			"properties": map[string]any{
				"projectId": map[string]any{"type": "string"},
				"total":     map[string]any{"type": "integer"},
			},
		},
	}
	page := map[string]any{
		"type":     "object",
		"required": []string{"conversations", "total", "limit", "offset"},
		"properties": map[string]any{
			"conversations": map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/Conversation"}},
			"total":         map[string]any{"type": "integer"},
			"limit":         map[string]any{"type": "integer"},
			"offset":        map[string]any{"type": "integer"},
			"projectGroups": groups,
		},
	}
	return map[string]any{
		"tags":           []string{"conversation management"},
		"summary":        "list conversations",
		"x-i18n-summary": "listConversations",
		"description":    "get conversation list; supports pagination and search",
		"operationId":    "listConversations",
		"parameters": []map[string]any{
			query("limit", "return count limit", map[string]any{"type": "integer", "default": list.DefaultChatLimit, "minimum": 1, "maximum": list.MaxChatLimit}),
			query("offset", "offset", map[string]any{"type": "integer", "default": 0, "minimum": 0}),
			query("search", "search keywords", map[string]any{"type": "string"}),
			query("project_id", "filter by project; pass __none__ for conversations without a bound project only", map[string]any{"type": "string"}),
			query("sort_by", "sort field: updated_at (default) or created_at", map[string]any{"type": "string", "enum": []string{"updated_at", "created_at"}}),
			query("archived", "archive filter: false/active (default, active conversations only), true/archived (archived only), all (everything)", map[string]any{
				"type": "string", "default": "false", "enum": []string{"false", "true", "active", "archived", "all", "0", "1", "no", "yes"},
			}),
			query("group_by_project", "pass 1 to include matching conversation counts for all visible projects", map[string]any{"type": "string", "enum": []string{"0", "1"}}),
		},
		"responses": map[string]any{
			"200": map[string]any{
				"description": "fetched successfully",
				"content":     map[string]any{"application/json": map[string]any{"schema": page}},
			},
			"400": map[string]any{"description": "request parameter error"},
			"401": map[string]any{"description": "unauthorized; a valid token is required"},
			"403": map[string]any{"description": "insufficient permissions"},
			"500": map[string]any{"description": "internal server error"},
		},
	}
}

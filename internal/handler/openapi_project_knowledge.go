package handler

func projectKnowledgePath() map[string]any {
	parameters := []map[string]any{
		{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
	}
	jsonContent := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	failure := func(description string) map[string]any {
		return map[string]any{"description": description, "content": jsonContent(map[string]any{"$ref": "#/components/schemas/Error"})}
	}
	version := map[string]any{"type": "integer", "format": "int64", "minimum": 0, "description": "linked version; 0 before first save."}
	category := map[string]any{
		"type": "object", "required": []string{"category", "count", "missing"},
		"properties": map[string]any{
			"category": map[string]any{"type": "string"},
			"count":    map[string]any{"type": "integer", "minimum": 0},
			"missing":  map[string]any{"type": "boolean"},
		},
	}
	pin := map[string]any{
		"type": "object", "required": []string{"id", "category", "title", "updated_at", "total_runes", "preview", "truncated", "missing"},
		"properties": map[string]any{
			"id":          map[string]any{"type": "string"},
			"category":    map[string]any{"type": "string"},
			"title":       map[string]any{"type": "string"},
			"updated_at":  map[string]any{"type": "string"},
			"total_runes": map[string]any{"type": "integer", "minimum": 0},
			"preview":     map[string]any{"type": "string", "maxLength": projectPreviewLimit},
			"truncated":   map[string]any{"type": "boolean"},
			"missing":     map[string]any{"type": "boolean"},
		},
	}
	view := map[string]any{
		"type":     "object",
		"required": []string{"enabled", "can_edit", "version", "categories", "pinned_items", "preview_limit", "preview_runes", "max_categories", "max_pinned_items"},
		"properties": map[string]any{
			"enabled":          map[string]any{"type": "boolean", "enum": []bool{true}},
			"can_edit":         map[string]any{"type": "boolean", "description": "whether the current user can edit links. Archived projects are read-only."},
			"version":          version,
			"categories":       map[string]any{"type": "array", "items": category},
			"pinned_items":     map[string]any{"type": "array", "items": pin},
			"preview_limit":    map[string]any{"type": "integer", "example": projectPreviewLimit, "description": "the preview character limit shared by all pinned documents, counted in Unicode code points."},
			"preview_runes":    map[string]any{"type": "integer", "minimum": 0, "maximum": projectPreviewLimit},
			"max_categories":   map[string]any{"type": "integer", "example": maxProjectCategories},
			"max_pinned_items": map[string]any{"type": "integer", "example": maxProjectPins},
		},
	}
	disabled := map[string]any{
		"type": "object", "required": []string{"enabled"},
		"properties": map[string]any{"enabled": map[string]any{"type": "boolean", "enum": []bool{false}}},
	}
	update := map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"version", "categories", "pinned_item_ids"},
		"properties": map[string]any{
			"version":         version,
			"categories":      map[string]any{"type": "array", "maxItems": maxProjectCategories, "items": map[string]any{"type": "string", "minLength": 1}, "description": "Full name of the knowledge base top-level category."},
			"pinned_item_ids": map[string]any{"type": "array", "maxItems": maxProjectPins, "items": map[string]any{"type": "string", "minLength": 1}, "description": "Submit knowledge item IDs in pinned order."},
		},
	}
	return map[string]any{
		"get": map[string]any{
			"tags": []string{"project management"}, "summary": "read project knowledge links", "operationId": "getProjectKnowledge",
			"description": "requires the project's project:read and the knowledge base's knowledge:read permissions. Returns linked directory and pinned document previews, with stale references marked missing. When the knowledge base is disabled, only enabled=false is returned.",
			"parameters":  parameters,
			"responses": map[string]any{
				"200": map[string]any{"description": "project knowledge links or knowledge base disabled state", "content": jsonContent(map[string]any{"oneOf": []map[string]any{view, disabled}})},
				"401": failure("unauthorized"),
				"403": failure("no permission to read project or knowledge base"),
				"404": failure("project does not exist"),
				"500": failure("failed to access project knowledge"),
			},
		},
		"put": map[string]any{
			"tags": []string{"project management"}, "summary": "replace project knowledge links", "operationId": "replaceProjectKnowledge",
			"description": "requires the project's project:read, project:write, and the knowledge base's knowledge:read permissions. Submit the most recently read version plus two complete arrays; the request body is at most 64 KiB. Empty arrays clear the corresponding links. Validate array lengths first, then deduplicate by first occurrence. Existing stale references may be kept. The version increments after saving; shared knowledge originals and global retrieval scope are not modified.",
			"parameters":  parameters,
			"requestBody": map[string]any{"required": true, "content": jsonContent(update)},
			"responses": map[string]any{
				"200": map[string]any{"description": "saved links, versions, and preview", "content": jsonContent(view)},
				"400": failure("invalid request format, exceeds limits, or the new reference does not exist"),
				"401": failure("unauthorized"),
				"403": failure("no permission to read/write project or read knowledge base"),
				"404": failure("project does not exist"),
				"409": failure("the project is archived or its linked version changed; re-read the project knowledge"),
				"500": failure("failed to access project knowledge"),
				"503": failure("knowledge base not enabled"),
			},
		},
	}
}

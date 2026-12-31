package knowledge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"cyberstrike-ai/internal/knowledge/taxonomy"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"cyberstrike-ai/internal/promptguard"

	"go.uber.org/zap"
)

// ProjectKnowledgeLinks describes the knowledge categories and pinned item IDs
// linked to the conversation's bound project or an explicitly requested project.
type ProjectKnowledgeLinks struct {
	ProjectID           string
	ProjectName         string
	BoundToConversation bool
	Categories          []string
	PinnedItemIDs       []string
}

// ProjectLinkResolver resolves project-linked knowledge references for MCP tool calls.
// When requireProject is false and no project is bound (or the caller lacks project:read),
// it should return (nil, nil) so global knowledge tools still operate normally.
type ProjectLinkResolver func(ctx context.Context, explicitProject string, requireProject bool) (*ProjectKnowledgeLinks, error)

type toolConfig struct {
	projectResolver ProjectLinkResolver
}

// ToolOption customizes built-in knowledge MCP tool registration.
type ToolOption func(*toolConfig)

// WithProjectLinkResolver wires project-linked knowledge resolution into built-in knowledge tools.
func WithProjectLinkResolver(fn ProjectLinkResolver) ToolOption {
	return func(cfg *toolConfig) {
		cfg.projectResolver = fn
	}
}

func toolTextResult(text string, isError bool) *mcp.ToolResult {
	return &mcp.ToolResult{
		Content: []mcp.Content{{Type: "text", Text: text}},
		IsError: isError,
	}
}

func toolStringArg(args map[string]interface{}, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func toolExactStringArg(args map[string]interface{}, key string) string {
	v, _ := args[key].(string)
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return v
}

func toolIntArg(args map[string]interface{}, key string, def int) int {
	switch n := args[key].(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return def
	}
}

func toolBoolArg(args map[string]interface{}, key string) (val bool, present bool) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return false, false
	}
	b, isBool := raw.(bool)
	return b, isBool
}

// RegisterKnowledgeTool 注册知识检索、目录枚举与全文读取工具到 MCP 服务器。
func RegisterKnowledgeTool(
	mcpServer *mcp.Server,
	retriever *Retriever,
	manager *Manager,
	logger *zap.Logger,
	opts ...ToolOption,
) {
	var cfg toolConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	RegisterTaxonomyTool(mcpServer, logger)

	// 1. 获取所有可用的风险类型（一级分类）列表
	listRiskTypesTool := mcp.Tool{
		Name:             builtin.ToolListKnowledgeRiskTypes,
		Description:      "Get the list of all available top-level categories / risk types (risk_type) in the knowledge base. Before searching or browsing the knowledge base, call this to see all category names, then combine with " + builtin.ToolListKnowledgeItems + " / " + builtin.ToolSearchKnowledgeBase + " precise retrieval by category.",
		ShortDescription: "get the list of all available top-level categories (risk types) in the knowledge base",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
			"required":   []string{},
		},
	}

	mcpServer.RegisterTool(listRiskTypesTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if manager == nil {
			return toolTextResult("Error: knowledge base not enabled", true), nil
		}
		categories, err := manager.GetCategories()
		if err != nil {
			logger.Error("获取风险类型列表失败", zap.Error(err))
			return toolTextResult(fmt.Sprintf("failed to get risk type list: %v", err), true), nil
		}
		if len(categories) == 0 {
			return toolTextResult("No risk types in the knowledge base yet.", false), nil
		}

		var linked *ProjectKnowledgeLinks
		if cfg.projectResolver != nil {
			linked, _ = cfg.projectResolver(ctx, "", false)
		}

		var resultText strings.Builder
		resultText.WriteString(fmt.Sprintf("The knowledge base has %d risk types in total:\n\n", len(categories)))
		for i, category := range categories {
			tag := ""
			if linked != nil && slices.Contains(linked.Categories, category) {
				tag = " [current project linked]"
			}
			resultText.WriteString(fmt.Sprintf("%d. %s%s\n", i+1, category, tag))
		}
		if linked != nil && len(linked.Categories) > 0 {
			resultText.WriteString(fmt.Sprintf("\nThe current project (%s) already has linked categories: %s.", linked.ProjectName, strings.Join(linked.Categories, "、")))
		}
		resultText.WriteString("\nHint: you can call " + builtin.ToolListKnowledgeItems + " enumerate the document list of a specified category or the current project's linked directories, or when invoking " + builtin.ToolSearchKnowledgeBase + ", pass risk_type / project_only to narrow the retrieval scope.")
		return toolTextResult(resultText.String(), false), nil
	})
	logger.Debug("风险类型列表工具已注册", zap.String("toolName", listRiskTypesTool.Name))

	// 2. 枚举知识库条目（优先支持项目置顶/关联目录浏览，同时保留常规全局目录枚举与关键字筛选）
	listItemsTool := mcp.Tool{
		Name: builtin.ToolListKnowledgeItems,
		Description: "List the knowledge base's document inventory (title, ID, category, character length, and updated time; does not depend on the vector embedding index)." +
			"if the current conversation is bound to a project with linked knowledge and no filter is specified, the project's pinned documents and documents under linked directories are listed first;" +
			"You can also pass category to browse any category directory, search to search titles or bodies by keyword, or set project_only=true to filter within project-linked knowledge only. Once you have a document ID, call " + builtin.ToolGetKnowledgeItem + " Read the full text.",
		ShortDescription: "list documents under the project's links or a specified knowledge category",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"category": map[string]interface{}{
					"type":        "string",
					"description": "optional: filter the document list precisely by top-level category (directory name)",
				},
				"search": map[string]interface{}{
					"type":        "string",
					"description": "optional: match document title, category, or body content by keyword",
				},
				"project_only": map[string]interface{}{
					"type":        "boolean",
					"description": "optional: when true, list only the current project's (or project_id's) pinned documents and documents under linked directories; explicitly false browses the global shared knowledge base.",
				},
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "optional: conversations without a bound project can view a project's linked knowledge list via project ID or exact project name.",
				},
				"limit": map[string]interface{}{
					"type":        "integer",
					"minimum":     1,
					"maximum":     100,
					"default":     20,
					"description": "optional: max documents per page (default 20, max 100).",
				},
				"offset": map[string]interface{}{
					"type":        "integer",
					"minimum":     0,
					"default":     0,
					"description": "optional: pagination start offset (default 0).",
				},
			},
			"required": []string{},
		},
	}

	mcpServer.RegisterTool(listItemsTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if manager == nil {
			return toolTextResult("Error: knowledge base not enabled", true), nil
		}
		category := toolExactStringArg(args, "category")
		search := toolStringArg(args, "search")
		explicitProject := toolStringArg(args, "project_id")
		projectOnly, hasProjectOnly := toolBoolArg(args, "project_only")
		limit := min(max(toolIntArg(args, "limit", 20), 1), 100)
		offset := max(toolIntArg(args, "offset", 0), 0)

		requireProject := projectOnly || explicitProject != ""
		var links *ProjectKnowledgeLinks
		if cfg.projectResolver != nil {
			var err error
			links, err = cfg.projectResolver(ctx, explicitProject, requireProject)
			if err != nil {
				return toolTextResult("Error: "+err.Error(), true), nil
			}
		} else if requireProject {
			return toolTextResult("Error: project knowledge link resolution is not enabled in this environment", true), nil
		}

		projectHasLinks := links != nil && (len(links.Categories) > 0 || len(links.PinnedItemIDs) > 0)
		// Default to project scope when explicitly requested, project_id was passed,
		// or no filter was given inside a bound project that actually has linked knowledge.
		useProjectScope := projectOnly || (explicitProject != "" && (!hasProjectOnly || projectOnly)) ||
			(!hasProjectOnly && category == "" && search == "" && projectHasLinks)

		if useProjectScope {
			if links == nil {
				return toolTextResult("Error: the current conversation is not bound to a project; pass project_id, or set project_only to false to browse the global shared knowledge base.", true), nil
			}
			if !projectHasLinks {
				return toolTextResult(fmt.Sprintf("Project '%s' (%s) currently has no linked knowledge directories or pinned documents. Remove project_only (or set it to false) to browse the global shared knowledge base.", links.ProjectName, links.ProjectID), false), nil
			}
		}

		var body strings.Builder
		if useProjectScope && offset == 0 && category == "" && search == "" && len(links.PinnedItemIDs) > 0 {
			refs, err := manager.ProjectReferences(ctx, nil, links.PinnedItemIDs, 0)
			if err != nil {
				return toolTextResult(fmt.Sprintf("failed to read pinned project knowledge items: %v", err), true), nil
			}
			activePins := 0
			for _, pin := range refs.PinnedItems {
				if !pin.Missing {
					activePins++
				}
			}
			if activePins > 0 {
				fmt.Fprintf(&body, "Project '%s' pinned documents (%d):\n", links.ProjectName, activePins)
				for i, pin := range refs.PinnedItems {
					if pin.Missing {
						continue
					}
					fmt.Fprintf(&body, "%d. [%s] %s (ID: %s, %d characters, updated: %s) [project pinned]\n",
						i+1, pin.Category, pin.Title, pin.ID, pin.TotalRunes, pin.UpdatedAt)
				}
				body.WriteString("\n")
			}
		}

		q := CatalogQuery{
			Category: category,
			Search:   search,
			Limit:    limit,
			Offset:   offset,
		}
		if useProjectScope {
			q.RestrictToAllowed = true
			q.AllowedCategories = links.Categories
			q.AllowedItemIDs = links.PinnedItemIDs
		}

		page, err := manager.QueryCatalog(ctx, q)
		if err != nil {
			logger.Error("枚举知识库条目失败", zap.Error(err))
			return toolTextResult(fmt.Sprintf("failed to enumerate knowledge base entries: %v", err), true), nil
		}

		scopeLabel := "global shared knowledge base"
		if useProjectScope && links != nil {
			scopeLabel = fmt.Sprintf("Project '%s' linked scope (%d linked directories, %d pinned)", links.ProjectName, len(links.Categories), len(links.PinnedItemIDs))
		}
		fmt.Fprintf(&body, "Retrieval scope: %s\n", scopeLabel)
		if len(page.Items) == 0 {
			body.WriteString("No matching document entries found.")
			if useProjectScope {
				body.WriteString(": to expand to the global shared knowledge base, pass project_only=false or call first" + builtin.ToolListKnowledgeRiskTypes + "。")
			}
		} else {
			fmt.Fprintf(&body, "Matched %d documents in total (showing %d..%d):\n", page.Total, offset+1, offset+len(page.Items))
			for i, item := range page.Items {
				var tags []string
				if links != nil {
					if slices.Contains(links.PinnedItemIDs, item.ID) {
						tags = append(tags, "pin project")
					}
					if slices.Contains(links.Categories, item.Category) {
						tags = append(tags, "project association directory")
					}
				}
				tagSuffix := ""
				if len(tags) > 0 {
					tagSuffix = " [" + strings.Join(tags, " / ") + "]"
				}
				fmt.Fprintf(&body, "%d. [%s] %s (ID: %s, %d characters, updated: %s)%s\n",
					offset+i+1, item.Category, item.Title, item.ID, item.TotalRunes, item.UpdatedAt, tagSuffix)
			}
			if offset+len(page.Items) < page.Total {
				fmt.Fprintf(&body, "\n(%d more documents not shown; pass offset=%d to continue paging)", page.Total-(offset+len(page.Items)), offset+len(page.Items))
			}
		}
		body.WriteString("\nHint: call " + builtin.ToolGetKnowledgeItem + "(id=\"...\") read the full text of the specified document.")

		env := promptguard.NewEnvelope()
		return toolTextResult(env.Intro()+"\n"+env.Wrap("knowledge_items", strings.TrimSpace(body.String())), false), nil
	})
	logger.Debug("知识目录枚举工具已注册", zap.String("toolName", listItemsTool.Name))

	// 3. 按 ID 分段精读单篇知识文档全文
	getItemTool := mcp.Tool{
		Name: builtin.ToolGetKnowledgeItem,
		Description: "Read a document's original text by knowledge item ID (long documents support segmented reads via offset_runes / max_runes; does not depend on vector retrieval)." +
			"Suitable for reading the truncated remainder of a project's pinned documents, the original text of contracts/contacts/architecture designs under project-linked directories, or the full context of a document hit by semantic search.",
		ShortDescription: "read the full text of a knowledge base document by ID (segmented read supported)",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id": map[string]interface{}{
					"type":        "string",
					"description": "knowledge item ID (from the project's linked knowledge index, " + builtin.ToolListKnowledgeItems + " / " + builtin.ToolSearchKnowledgeBase + " output).",
				},
				"offset_runes": map[string]interface{}{
					"type":        "integer",
					"minimum":     0,
					"default":     0,
					"description": "optional: starting character offset (counted in Unicode characters; default 0). For long documents or after previewing the first 4096 characters, continue reading from the breakpoint.",
				},
				"max_runes": map[string]interface{}{
					"type":        "integer",
					"minimum":     200,
					"maximum":     32000,
					"default":     8000,
					"description": "optional: max characters to return this time (default 8000, max 32000).",
				},
			},
			"required": []string{"id"},
		},
	}

	mcpServer.RegisterTool(getItemTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if manager == nil {
			return toolTextResult("Error: knowledge base not enabled", true), nil
		}
		id := toolStringArg(args, "id")
		if id == "" {
			return toolTextResult("Error: parameter id cannot be empty", true), nil
		}
		offsetRunes := max(toolIntArg(args, "offset_runes", 0), 0)
		maxRunes := min(max(toolIntArg(args, "max_runes", 8000), 200), 32000)

		win, err := manager.ReadItemWindow(ctx, id, offsetRunes, maxRunes)
		if errors.Is(err, ErrKnowledgeItemNotFound) {
			return toolTextResult(fmt.Sprintf("No knowledge document found with ID %q; call %s first to verify the latest ID.", id, builtin.ToolListKnowledgeItems), true), nil
		}
		if err != nil {
			logger.Error("读取知识文档失败", zap.String("id", id), zap.Error(err))
			return toolTextResult(fmt.Sprintf("failed to read knowledge document: %v", err), true), nil
		}

		endRune := win.OffsetRunes + win.ReturnedRunes
		var body strings.Builder
		fmt.Fprintf(&body, "Source: [%s] %s (ID: %s)\nUpdated: %s\nCharacter range: %d..%d / %d total\n\n",
			win.Category, win.Title, win.ID, win.UpdatedAt, win.OffsetRunes, endRune, win.TotalRunes)
		if win.TotalRunes == 0 {
			body.WriteString("(document is empty)")
		} else if win.ReturnedRunes == 0 && win.OffsetRunes >= win.TotalRunes {
			fmt.Fprintf(&body, "(offset_runes=%d reached or exceeded the document length %d)", offsetRunes, win.TotalRunes)
		} else {
			body.WriteString(win.Content)
		}
		if win.HasMore {
			fmt.Fprintf(&body, "\n\n(The document is not fully read; to continue, call %s(id=%q, offset_runes=%d, max_runes=%d))",
				builtin.ToolGetKnowledgeItem, win.ID, endRune, maxRunes)
		}

		env := promptguard.NewEnvelope()
		return toolTextResult(env.Intro()+"\n"+env.Wrap("knowledge_item", body.String()), false), nil
	})
	logger.Debug("知识全文读取工具已注册", zap.String("toolName", getItemTool.Name))

	// 4. 向量语义搜索知识库（兼容原有全局/单分类检索，新增 project_only / project_id 项目范围过滤）
	searchTool := mcp.Tool{
		Name: builtin.ToolSearchKnowledgeBase,
		Description: "Perform vector semantic search in the knowledge base. Use when you need specific exploitation/detection methodology, or to locate relevant snippets semantically across many linked project documents." +
			"searches the global shared knowledge base by default; in a project-bound conversation, set project_only=true (or pass project_id) to search only that project's linked directories and pinned documents;" +
			"to deterministically list directory files or read a whole document, use " + builtin.ToolListKnowledgeItems + " vs. " + builtin.ToolGetKnowledgeItem + "。",
		ShortDescription: "search security and project knowledge in the knowledge base (vector semantic search)",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{
					"type":        "string",
					"description": "search query content describing the security knowledge or project material to find.",
				},
				"risk_type": map[string]interface{}{
					"type":        "string",
					"description": "optional: specify a top-level category / risk type (e.g. SQL injection, XSS, or a project-linked directory name). When unspecified, searches by global or project_only scope.",
				},
				"project_only": map[string]interface{}{
					"type":        "boolean",
					"description": "optional: when true, semantic search runs only within the current project's (or project_id's) linked knowledge directories and pinned documents.",
				},
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "optional: conversations without a bound project can specify a project ID or exact project name to search semantically within that project's linked knowledge.",
				},
			},
			"required": []string{"query"},
		},
	}

	searchHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if retriever == nil {
			return toolTextResult("Error: the knowledge base vector retriever is not ready; use "+builtin.ToolListKnowledgeItems+" vs. "+builtin.ToolGetKnowledgeItem+": browse and read documents directly.", true), nil
		}
		query := toolStringArg(args, "query")
		if query == "" {
			return toolTextResult("Error: query parameter cannot be empty", true), nil
		}
		riskType := toolExactStringArg(args, "risk_type")
		explicitProject := toolStringArg(args, "project_id")
		projectOnly, hasProjectOnly := toolBoolArg(args, "project_only")
		scopeToProject := projectOnly || (explicitProject != "" && (!hasProjectOnly || projectOnly))

		searchReq := &SearchRequest{
			Query:    query,
			RiskType: riskType,
			TopK:     5,
		}
		if scopeToProject {
			if cfg.projectResolver == nil {
				return toolTextResult("Error: project knowledge link resolution is not enabled in this environment", true), nil
			}
			links, err := cfg.projectResolver(ctx, explicitProject, true)
			if err != nil {
				return toolTextResult("Error: "+err.Error(), true), nil
			}
			if links == nil {
				return toolTextResult("Error: the current conversation is not bound to a project; pass project_id or set project_only to false.", true), nil
			}
			if len(links.Categories) == 0 && len(links.PinnedItemIDs) == 0 {
				return toolTextResult(fmt.Sprintf("Project '%s' (%s) currently has no linked knowledge directories or pinned documents; to search the global shared knowledge base, set project_only to false.", links.ProjectName, links.ProjectID), false), nil
			}
			searchReq.RestrictToScope = true
			searchReq.Categories = links.Categories
			searchReq.AllowedItemIDs = links.PinnedItemIDs
		}

		logger.Info("执行知识库检索",
			zap.String("query", query),
			zap.String("riskType", riskType),
			zap.Bool("projectOnly", scopeToProject),
		)

		results, err := retriever.Search(ctx, searchReq)
		if err != nil {
			logger.Error("知识库检索失败", zap.Error(err))
			return toolTextResult(fmt.Sprintf("retrieval failed: %v", err), true), nil
		}

		if len(results) == 0 {
			hint := fmt.Sprintf("No knowledge found for the query '%s'. Suggestions:\n1. Try different keywords\n2. Call %s to enumerate the catalog and %s to read the full text\n3. Check the category/risk type or index status",
				query, builtin.ToolListKnowledgeItems, builtin.ToolGetKnowledgeItem)
			if scopeToProject {
				hint += "\n4. project_only=true is currently enabled; set it to false to search the global shared knowledge base"
			}
			return toolTextResult(hint, false), nil
		}

		// 按余弦相似度（Score）降序
		sort.Slice(results, func(i, j int) bool {
			return results[i].Score > results[j].Score
		})

		type itemGroup struct {
			itemID   string
			results  []*RetrievalResult
			maxScore float64
		}
		itemGroups := make([]*itemGroup, 0)
		itemMap := make(map[string]*itemGroup)

		for _, result := range results {
			itemID := result.Item.ID
			group, exists := itemMap[itemID]
			if !exists {
				group = &itemGroup{
					itemID:   itemID,
					results:  make([]*RetrievalResult, 0),
					maxScore: result.Score,
				}
				itemMap[itemID] = group
				itemGroups = append(itemGroups, group)
			}
			group.results = append(group.results, result)
			if result.Score > group.maxScore {
				group.maxScore = result.Score
			}
		}

		sort.Slice(itemGroups, func(i, j int) bool {
			return itemGroups[i].maxScore > itemGroups[j].maxScore
		})

		retrievedItemIDs := make([]string, 0, len(itemGroups))
		var resultText strings.Builder
		resultText.WriteString(fmt.Sprintf("Found %d related knowledge fragments:\n\n", len(results)))

		resultIndex := 1
		for _, group := range itemGroups {
			itemResults := group.results
			mainResult := itemResults[0]
			maxScore := mainResult.Score
			for _, result := range itemResults {
				if result.Score > maxScore {
					maxScore = result.Score
					mainResult = result
				}
			}

			sort.Slice(itemResults, func(i, j int) bool {
				return itemResults[i].Chunk.ChunkIndex < itemResults[j].Chunk.ChunkIndex
			})

			resultText.WriteString(fmt.Sprintf("--- Result %d (similarity: %.2f%%) ---\n",
				resultIndex, mainResult.Similarity*100))
			resultText.WriteString(fmt.Sprintf("Source: [%s] %s (ID: %s)\n", mainResult.Item.Category, mainResult.Item.Title, mainResult.Item.ID))

			if len(itemResults) == 1 {
				resultText.WriteString(fmt.Sprintf("Content snippet:\n%s\n", mainResult.Chunk.ChunkText))
			} else {
				resultText.WriteString("Content snippets (in document order):\n")
				for i, result := range itemResults {
					marker := ""
					if result.Chunk.ID == mainResult.Chunk.ID {
						marker = " [primary match]"
					}
					resultText.WriteString(fmt.Sprintf("  [Snippet %d%s]\n%s\n", i+1, marker, result.Chunk.ChunkText))
				}
			}
			resultText.WriteString("\n")

			if !contains(retrievedItemIDs, group.itemID) {
				retrievedItemIDs = append(retrievedItemIDs, group.itemID)
			}
			resultIndex++
		}

		resultText.WriteString("Hint: to read a source document's full context, call " + builtin.ToolGetKnowledgeItem + "(id=\"...\")。\n")

		if len(retrievedItemIDs) > 0 {
			metadataJSON, _ := json.Marshal(map[string]interface{}{
				"_metadata": map[string]interface{}{
					"retrievedItemIDs": retrievedItemIDs,
				},
			})
			resultText.WriteString(fmt.Sprintf("\n<!-- METADATA: %s -->", string(metadataJSON)))
		}

		return toolTextResult(resultText.String(), false), nil
	}

	mcpServer.RegisterTool(searchTool, searchHandler)
	logger.Debug("知识检索工具已注册", zap.String("toolName", searchTool.Name))
}

// RegisterTaxonomyTool is independent of vector search and its configuration.
func RegisterTaxonomyTool(server *mcp.Server, logger *zap.Logger) {
	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolLookupSecurityTaxonomy,
		Description:      "offline lookup of WSTG, CWE, or MITRE ATT&CK classification IDs and briefs, for annotating and cross-checking reports.",
		ShortDescription: "query security classification ID and brief",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"source": map[string]any{"type": "string", "enum": []string{"wstg", "cwe", "attack"}},
				"query":  map[string]any{"type": "string", "description": "full ID or space-separated keywords"},
				"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
			},
			"required": []string{"source", "query"},
		},
	}, func(_ context.Context, args map[string]any) (*mcp.ToolResult, error) {
		result := func(text string, isError bool) *mcp.ToolResult {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: text}}, IsError: isError}
		}
		source, _ := args["source"].(string)
		source = strings.ToLower(strings.TrimSpace(source))
		if source != "wstg" && source != "cwe" && source != "attack" {
			return result("source must be wstg, cwe, or attack.", true), nil
		}
		query, _ := args["query"].(string)
		if strings.TrimSpace(query) == "" {
			return result("query cannot be empty.", true), nil
		}
		pack, err := taxonomy.Default()
		if err != nil {
			logger.Error("加载离线分类失败", zap.Error(err))
			return result("Offline classification temporarily unavailable.", true), nil
		}
		var limit int
		switch n := args["limit"].(type) {
		case float64:
			if n > 0 {
				limit = int(min(n, 20))
			}
		case int:
			limit = n
		}
		entries := pack.Search(source, query, limit)
		if len(entries) == 0 {
			return result("No matching category entries.", false), nil
		}
		var body strings.Builder
		for _, entry := range entries {
			fmt.Fprintf(&body, "- %s · %s\n  %s\n", entry.ID, entry.Title, entry.Summary)
		}
		env := promptguard.NewEnvelope()
		return result(env.Intro()+"\n"+env.Wrap("security_taxonomy", strings.TrimSpace(body.String())), false), nil
	})
}

// contains 检查切片是否包含元素
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

package handler

import (
	"net/http"

	"cyberstrike-ai/internal/database"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// OpenAPIHandler OpenAPI处理器
type OpenAPIHandler struct {
	db               *database.DB
	logger           *zap.Logger
	conversationHdlr *ConversationHandler
	agentHdlr        *AgentHandler
}

// NewOpenAPIHandler 创建新的OpenAPI处理器
func NewOpenAPIHandler(db *database.DB, logger *zap.Logger, conversationHdlr *ConversationHandler, agentHdlr *AgentHandler) *OpenAPIHandler {
	return &OpenAPIHandler{
		db:               db,
		logger:           logger,
		conversationHdlr: conversationHdlr,
		agentHdlr:        agentHdlr,
	}
}

// GetOpenAPISpec 获取OpenAPI规范
func (h *OpenAPIHandler) GetOpenAPISpec(c *gin.Context) {
	host := c.Request.Host
	scheme := "http"
	if c.Request.TLS != nil {
		scheme = "https"
	}

	finalizationRequestSchema := map[string]interface{}{
		"type":        "object",
		"description": "Final-reply delivery policy. The backend does not infer execution intent from natural language content; the execution entry point must explicitly declare whether completed tool evidence is required.",
		"properties": map[string]interface{}{
			"requireExecutionEvidence": map[string]interface{}{
				"type":        "boolean",
				"description": "when true, missing completed tool execution records trigger a no-injection continuation or final block; ordinary chats may omit it or set false.",
			},
		},
	}
	vulnerabilityArchiveParameter := map[string]interface{}{
		"name":        "archived",
		"in":          "query",
		"description": "false shows only unarchived, true only archived, all shows everything.",
		"schema":      map[string]interface{}{"type": "string", "enum": []string{"false", "true", "all"}, "default": "false"},
	}

	spec := map[string]interface{}{
		"openapi": "3.0.0",
		"info": map[string]interface{}{
			"title":       "CyberStrikeAI API",
			"description": "AI-driven automated security testing platform API documentation",
			"version":     "1.0.0",
			"contact": map[string]interface{}{
				"name": "CyberStrikeAI",
			},
		},
		"servers": []map[string]interface{}{
			{
				"url":         scheme + "://" + host,
				"description": "current server",
			},
		},
		"components": map[string]interface{}{
			"securitySchemes": map[string]interface{}{
				"bearerAuth": map[string]interface{}{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT",
					"description":  "Authenticate with a Bearer token. Obtain the token via the /api/auth/login endpoint.",
				},
			},
			"schemas": map[string]interface{}{
				"CreateConversationRequest": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"title": map[string]interface{}{
							"type":        "string",
							"description": "conversation title",
							"example":     "web application security testing",
						},
						"projectId": map[string]interface{}{
							"type":        "string",
							"description": "bound project ID (optional; shared fact blackboard)",
						},
					},
				},
				"SetConversationProjectRequest": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"projectId": map[string]interface{}{
							"type":        "string",
							"description": "project ID; an empty string means unbind",
						},
					},
					"required": []string{"projectId"},
				},
				"AgentChatResponse": map[string]interface{}{
					"type":        "object",
					"description": "Agent non-streaming response. response is deliverable text only; whether it is a successful final reply is determined by finalized/finalizable/status.",
					"properties": map[string]interface{}{
						"response": map[string]interface{}{
							"type":        "string",
							"description": "Text delivered to the user. When finalized=false it is a block/incomplete note, not a success conclusion.",
						},
						"conversationId": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"assistantMessageId": map[string]interface{}{
							"type":        "string",
							"description": "assistant message ID (returned by some endpoints)",
						},
						"mcpExecutionIds": map[string]interface{}{
							"type":        "array",
							"description": "MCP tool execution IDs linked this round",
							"items":       map[string]interface{}{"type": "string"},
						},
						"agentMode": map[string]interface{}{
							"type":        "string",
							"description": "agent mode, e.g. single, deep, workflow",
						},
						"finalized": map[string]interface{}{
							"type":        "boolean",
							"description": "whether the final-reply check passed; only true counts as a successful final reply.",
						},
						"finalizable": map[string]interface{}{
							"type":        "boolean",
							"description": "whether the candidate output can be promoted to the final reply.",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "finalized status",
							"enum":        []string{"completed", "in_progress", "blocked", "failed", "cancelled", "awaiting_hitl"},
						},
						"completionReason": map[string]interface{}{
							"type":        "string",
							"description": "finalization or block reason, e.g. verified, pending_tool_executions, missing_execution_evidence",
						},
						"evidenceVerified": map[string]interface{}{
							"type":        "boolean",
							"description": "whether evidence meets finalization requirements",
						},
						"evidenceRefs": map[string]interface{}{
							"type":        "array",
							"description": "evidence citation, e.g. mcp_execution:<id>",
							"items":       map[string]interface{}{"type": "string"},
						},
						"pendingExecutionIds": map[string]interface{}{
							"type":        "array",
							"description": "tool execution IDs still queued/running",
							"items":       map[string]interface{}{"type": "string"},
						},
						"missingChecks": map[string]interface{}{
							"type":        "array",
							"description": "list of reasons for failing finalization checks",
							"items":       map[string]interface{}{"type": "string"},
						},
					},
					"required": []string{"response", "conversationId", "finalized", "finalizable", "status", "evidenceVerified"},
				},
				"Conversation": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
							"example":     "550e8400-e29b-41d4-a716-446655440000",
						},
						"title": map[string]interface{}{
							"type":        "string",
							"description": "conversation title",
							"example":     "web application security testing",
						},
						"createdAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "created at",
						},
						"updatedAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "updated at",
						},
						"projectId": map[string]interface{}{
							"type":        "string",
							"description": "bound project ID (optional)",
						},
					},
				},
				"ConversationDetail": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"title": map[string]interface{}{
							"type":        "string",
							"description": "conversation title",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "conversation status: active (in progress), completed, failed",
							"enum":        []string{"active", "completed", "failed"},
						},
						"createdAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "created at",
						},
						"updatedAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "updated at",
						},
						"messages": map[string]interface{}{
							"type":        "array",
							"description": "message list",
							"items": map[string]interface{}{
								"$ref": "#/components/schemas/Message",
							},
						},
						"messageCount": map[string]interface{}{
							"type":        "integer",
							"description": "message count",
						},
					},
				},
				"Message": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "message ID",
						},
						"conversationId": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"role": map[string]interface{}{
							"type":        "string",
							"description": "message role: user or assistant",
							"enum":        []string{"user", "assistant"},
						},
						"content": map[string]interface{}{
							"type":        "string",
							"description": "message content",
						},
						"createdAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "created at",
						},
					},
				},
				"ConversationResults": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"conversationId": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"messages": map[string]interface{}{
							"type":        "array",
							"description": "message list",
							"items": map[string]interface{}{
								"$ref": "#/components/schemas/Message",
							},
						},
						"vulnerabilities": map[string]interface{}{
							"type":        "array",
							"description": "list of discovered vulnerabilities",
							"items": map[string]interface{}{
								"$ref": "#/components/schemas/Vulnerability",
							},
						},
						"executionResults": map[string]interface{}{
							"type":        "array",
							"description": "execution result list",
							"items": map[string]interface{}{
								"$ref": "#/components/schemas/ExecutionResult",
							},
						},
					},
				},
				"Vulnerability": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability ID",
						},
						"title": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability title",
						},
						"description": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability description",
						},
						"severity": map[string]interface{}{
							"type":        "string",
							"description": "severity",
							"enum":        []string{"critical", "high", "medium", "low", "info"},
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "status",
							"enum":        []string{"open", "confirmed", "fixed", "false_positive", "ignored"},
						},
						"archived":         map[string]interface{}{"type": "boolean", "description": "vulnerability archived individually or with its project"},
						"project_archived": map[string]interface{}{"type": "boolean", "description": "owning project is archived"},
						"target": map[string]interface{}{
							"type":        "string",
							"description": "affected target",
						},
					},
				},
				"AssetImportItem": map[string]interface{}{
					"type":        "object",
					"description": "assets to import; at least one of host/ip/domain must be non-empty",
					"properties": map[string]interface{}{
						"project_id":         map[string]interface{}{"type": "string", "description": "owning project ID; the caller must have access"},
						"host":               map[string]interface{}{"type": "string", "maxLength": 500, "example": "https://app.example.com:443"},
						"ip":                 map[string]interface{}{"type": "string", "example": "192.0.2.10"},
						"port":               map[string]interface{}{"type": "integer", "minimum": 0, "maximum": 65535, "example": 443},
						"domain":             map[string]interface{}{"type": "string", "example": "app.example.com"},
						"protocol":           map[string]interface{}{"type": "string", "example": "https"},
						"title":              map[string]interface{}{"type": "string", "maxLength": 500},
						"server":             map[string]interface{}{"type": "string", "maxLength": 255, "example": "nginx"},
						"country":            map[string]interface{}{"type": "string"},
						"province":           map[string]interface{}{"type": "string"},
						"city":               map[string]interface{}{"type": "string"},
						"responsible_person": map[string]interface{}{"type": "string", "maxLength": 255, "description": "asset owner"},
						"department":         map[string]interface{}{"type": "string", "maxLength": 255, "description": "department"},
						"business_system":    map[string]interface{}{"type": "string", "maxLength": 255, "description": "owning business system"},
						"environment":        map[string]interface{}{"type": "string", "enum": []string{"production", "staging", "testing", "development", "other"}},
						"criticality":        map[string]interface{}{"type": "string", "enum": []string{"critical", "high", "medium", "low"}},
						"source":             map[string]interface{}{"type": "string"},
						"source_query":       map[string]interface{}{"type": "string"},
						"status":             map[string]interface{}{"type": "string", "enum": []string{"active", "inactive"}, "default": "active"},
						"tags": map[string]interface{}{
							"type":     "array",
							"maxItems": 30,
							"items":    map[string]interface{}{"type": "string", "maxLength": 64},
						},
					},
				},
				"AssetImportRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"assets"},
					"properties": map[string]interface{}{
						"assets": map[string]interface{}{
							"type":     "array",
							"minItems": 1,
							"maxItems": 100000,
							"items":    map[string]interface{}{"$ref": "#/components/schemas/AssetImportItem"},
						},
						"source":       map[string]interface{}{"type": "string", "description": "default source used when an asset's source is not filled"},
						"source_query": map[string]interface{}{"type": "string", "description": "default source query or import filename"},
					},
				},
				"AssetImportResult": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"created": map[string]interface{}{"type": "integer", "description": "new count", "example": 120},
						"updated": map[string]interface{}{"type": "integer", "description": "deduplication merge count", "example": 8},
						"skipped": map[string]interface{}{"type": "integer", "description": "skip count", "example": 2},
					},
				},
				"ExecutionResult": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "execution ID",
						},
						"toolName": map[string]interface{}{
							"type":        "string",
							"description": "tool name",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "execution status",
							"enum":        []string{"queued", "running", "completed", "failed", "cancelled", "hard_timeout", "orphaned"},
						},
						"result": map[string]interface{}{
							"type":        "string",
							"description": "execution result",
						},
						"createdAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "created at",
						},
					},
				},
				"Error": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"error": map[string]interface{}{
							"type":        "string",
							"description": "error message",
						},
					},
				},
				"LoginRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"password"},
					"properties": map[string]interface{}{
						"password": map[string]interface{}{
							"type":        "string",
							"description": "login password",
						},
					},
				},
				"LoginResponse": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"token": map[string]interface{}{
							"type":        "string",
							"description": "auth token",
						},
						"expires_at": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "token expiry time",
						},
						"session_duration_hr": map[string]interface{}{
							"type":        "integer",
							"description": "session duration (hours)",
						},
					},
				},
				"ChangePasswordRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"oldPassword", "newPassword"},
					"properties": map[string]interface{}{
						"oldPassword": map[string]interface{}{
							"type":        "string",
							"description": "current password",
						},
						"newPassword": map[string]interface{}{
							"type":        "string",
							"description": "new password (at least 8 characters)",
						},
					},
				},
				"UpdateConversationRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"title"},
					"properties": map[string]interface{}{
						"title": map[string]interface{}{
							"type":        "string",
							"description": "conversation title",
						},
					},
				},
				"BatchTaskRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"tasks"},
					"properties": map[string]interface{}{
						"title": map[string]interface{}{
							"type":        "string",
							"description": "task title (optional)",
						},
						"tasks": map[string]interface{}{
							"type":        "array",
							"description": "task list, one per line",
							"items": map[string]interface{}{
								"type": "string",
							},
						},
						"role": map[string]interface{}{
							"type":        "string",
							"description": "role name (optional)",
						},
						"agentMode": map[string]interface{}{
							"type":        "string",
							"description": "agent modes: single (Pi single-agent, default) | deep | plan_execute | supervisor",
							"enum":        []string{"single", "deep", "plan_execute", "supervisor"},
						},
						"scheduleMode": map[string]interface{}{
							"type":        "string",
							"description": "scheduling mode (manual | cron)",
							"enum":        []string{"manual", "cron"},
						},
						"cronExpr": map[string]interface{}{
							"type":        "string",
							"description": "cron expression (required when scheduleMode=cron)",
						},
						"executeNow": map[string]interface{}{
							"type":        "boolean",
							"description": "execute immediately after creation (default false)",
						},
					},
				},
				"BatchQueue": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "queue ID",
						},
						"title": map[string]interface{}{
							"type":        "string",
							"description": "queue title",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "queue status",
							"enum":        []string{"pending", "running", "paused", "completed", "failed"},
						},
						"tasks": map[string]interface{}{
							"type":        "array",
							"description": "task list",
							"items": map[string]interface{}{
								"type": "object",
							},
						},
						"createdAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "created at",
						},
					},
				},
				"CancelAgentLoopRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"conversationId"},
					"properties": map[string]interface{}{
						"conversationId": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"reason": map[string]interface{}{
							"type":        "string",
							"description": "optional. Same as the MCP monitoring page's 'terminate and explain': when non-empty, merged into the text the current tool returns to the model (including the USER INTERRUPT NOTE block)",
						},
						"continueAfter": map[string]interface{}{
							"type":        "boolean",
							"description": "when true, only the currently running MCP tool call is terminated (the whole round is not cancelled); a tool must be executing, otherwise 400",
						},
					},
				},
				"AgentTask": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"conversationId": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "task status",
							"enum":        []string{"running", "completed", "failed", "cancelled", "timeout"},
						},
						"startedAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "start time",
						},
					},
				},
				"CreateVulnerabilityRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"conversation_id", "title", "description", "severity", "type", "target", "reproduction_steps", "evidence", "impact", "recommendation"},
					"properties": map[string]interface{}{
						"conversation_id": map[string]interface{}{
							"type":        "string",
							"description": "conversation ID",
						},
						"title": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability title",
						},
						"description": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability description",
						},
						"severity": map[string]interface{}{
							"type":        "string",
							"description": "severity",
							"enum":        []string{"critical", "high", "medium", "low", "info"},
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "status",
							"enum":        []string{"open", "closed", "fixed"},
						},
						"type": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability type",
						},
						"target": map[string]interface{}{
							"type":        "string",
							"description": "affected target",
						},
						"preconditions":      map[string]interface{}{"type": "string", "description": "prerequisites"},
						"reproduction_steps": map[string]interface{}{"type": "string", "description": "reproduction steps"},
						"evidence":           map[string]interface{}{"type": "string", "description": "evidence/POC including request/response, command output, screenshot descriptions, logs, etc."},
						"impact": map[string]interface{}{
							"type":        "string",
							"description": "impact",
						},
						"recommendation": map[string]interface{}{
							"type":        "string",
							"description": "remediation",
						},
						"retest_notes": map[string]interface{}{"type": "string", "description": "retest method"},
						"retest_log":   map[string]interface{}{"type": "string", "description": "retest records (read-only, appended by the retest flow)"},
					},
				},
				"UpdateVulnerabilityRequest": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"title": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability title",
						},
						"description": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability description",
						},
						"severity": map[string]interface{}{
							"type":        "string",
							"description": "severity",
							"enum":        []string{"critical", "high", "medium", "low", "info"},
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "status",
							"enum":        []string{"open", "confirmed", "fixed", "false_positive", "ignored"},
						},
						"type": map[string]interface{}{
							"type":        "string",
							"description": "vulnerability type",
						},
						"target": map[string]interface{}{
							"type":        "string",
							"description": "affected target",
						},
						"preconditions":      map[string]interface{}{"type": "string", "description": "prerequisites"},
						"reproduction_steps": map[string]interface{}{"type": "string", "description": "reproduction steps"},
						"evidence":           map[string]interface{}{"type": "string", "description": "evidence/POC including request/response, command output, screenshot descriptions, logs, etc."},
						"impact": map[string]interface{}{
							"type":        "string",
							"description": "impact",
						},
						"recommendation": map[string]interface{}{
							"type":        "string",
							"description": "remediation",
						},
						"retest_notes": map[string]interface{}{"type": "string", "description": "retest method"},
					},
				},
				"ListVulnerabilitiesResponse": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"vulnerabilities": map[string]interface{}{
							"type":        "array",
							"description": "vulnerability list",
							"items": map[string]interface{}{
								"$ref": "#/components/schemas/Vulnerability",
							},
						},
						"total": map[string]interface{}{
							"type":        "integer",
							"description": "total",
						},
						"page": map[string]interface{}{
							"type":        "integer",
							"description": "current page",
						},
						"page_size": map[string]interface{}{
							"type":        "integer",
							"description": "page size",
						},
						"total_pages": map[string]interface{}{
							"type":        "integer",
							"description": "total pages",
						},
					},
				},
				"VulnerabilityStats": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"total": map[string]interface{}{
							"type":        "integer",
							"description": "total vulnerabilities",
						},
						"by_severity": map[string]interface{}{
							"type":        "object",
							"description": "statistics by severity",
						},
						"by_status": map[string]interface{}{
							"type":        "object",
							"description": "statistics by status",
						},
					},
				},
				"RoleConfig": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"name": map[string]interface{}{
							"type":        "string",
							"description": "role name",
						},
						"description": map[string]interface{}{
							"type":        "string",
							"description": "role description",
						},
						"enabled": map[string]interface{}{
							"type":        "boolean",
							"description": "enable",
						},
						"systemPrompt": map[string]interface{}{
							"type":        "string",
							"description": "system prompt",
						},
						"userPrompt": map[string]interface{}{
							"type":        "string",
							"description": "user prompt",
						},
						"tools": map[string]interface{}{
							"type":        "array",
							"description": "tool list",
							"items": map[string]interface{}{
								"type": "string",
							},
						},
					},
				},
				"Skill": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"name": map[string]interface{}{
							"type":        "string",
							"description": "skill name",
						},
						"description": map[string]interface{}{
							"type":        "string",
							"description": "skill description",
						},
						"path": map[string]interface{}{
							"type":        "string",
							"description": "skill path",
						},
					},
				},
				"CreateSkillRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"name", "description"},
					"properties": map[string]interface{}{
						"name": map[string]interface{}{
							"type":        "string",
							"description": "skill name",
						},
						"description": map[string]interface{}{
							"type":        "string",
							"description": "skill description",
						},
					},
				},
				"UpdateSkillRequest": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"description": map[string]interface{}{
							"type":        "string",
							"description": "skill description",
						},
					},
				},
				"ToolExecution": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"type":        "string",
							"description": "execution ID",
						},
						"toolName": map[string]interface{}{
							"type":        "string",
							"description": "tool name",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "execution status",
							"enum":        []string{"queued", "running", "completed", "failed", "cancelled", "hard_timeout", "orphaned"},
						},
						"createdAt": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "created at",
						},
					},
				},
				"MonitorResponse": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"executions": map[string]interface{}{
							"type":        "array",
							"description": "execution record list (lightweight fields; no arguments/result)",
							"items": map[string]interface{}{
								"$ref": "#/components/schemas/ToolExecution",
							},
						},
						"summary": map[string]interface{}{
							"type":        "object",
							"description": "tool call summary",
						},
						"topTools": map[string]interface{}{
							"type":        "array",
							"description": "top N tools by call volume",
							"items": map[string]interface{}{
								"type": "object",
							},
						},
						"timestamp": map[string]interface{}{
							"type":        "string",
							"format":      "date-time",
							"description": "timestamp",
						},
						"total": map[string]interface{}{
							"type":        "integer",
							"description": "total execution records",
						},
						"page": map[string]interface{}{
							"type":        "integer",
							"description": "current page",
						},
						"pageSize": map[string]interface{}{
							"type":        "integer",
							"description": "page size",
						},
						"totalPages": map[string]interface{}{
							"type":        "integer",
							"description": "total pages",
						},
						"retentionDays": map[string]interface{}{
							"type":        "integer",
							"description": "execution record retention days",
						},
					},
				},
				"ConfigResponse": map[string]interface{}{
					"type":        "object",
					"description": "configuration info (including openai, vision, multi_agent, etc.)",
					"properties": map[string]interface{}{
						"proxy": map[string]interface{}{"type": "object", "description": "HTTP-tool-only egress policy: mode manual/fixed/pool, masked proxy_url/proxy_pool/proxy_source, strategy sticky/round_robin, max_attempts 1-10 (0=3), cooldown and min_switch_interval 0-86400 seconds. PUT persists and applies to subsequent HTTP invocations; model/other tool egress is unchanged."},
						"agent": map[string]interface{}{
							"$ref": "#/components/schemas/AgentConfig",
						},
						"vision": map[string]interface{}{
							"$ref": "#/components/schemas/VisionConfig",
						},
					},
				},
				"UpdateConfigRequest": map[string]interface{}{
					"type":        "object",
					"description": "update configuration request",
					"properties": map[string]interface{}{
						"proxy": map[string]interface{}{"type": "object", "description": "HTTP-tool-only egress policy: mode manual/fixed/pool, masked proxy_url/proxy_pool/proxy_source, strategy sticky/round_robin, max_attempts 1-10 (0=3), cooldown and min_switch_interval 0-86400 seconds. PUT persists and applies to subsequent HTTP invocations; model/other tool egress is unchanged."},
						"agent": map[string]interface{}{
							"$ref": "#/components/schemas/AgentConfig",
						},
						"vision": map[string]interface{}{
							"$ref": "#/components/schemas/VisionConfig",
						},
					},
				},
				"AgentConfig": map[string]interface{}{
					"type":        "object",
					"description": "Agent run and external MCP anti-stall protection configuration",
					"properties": map[string]interface{}{
						"max_iterations":                         map[string]interface{}{"type": "integer", "description": "max iterations"},
						"tool_timeout_minutes":                   map[string]interface{}{"type": "integer", "description": "hard timeout per tool execution (minutes)"},
						"tool_wait_timeout_seconds":              map[string]interface{}{"type": "integer", "description": "tool wait seconds per round; on expiry returns execution_id and the worker continues in the background"},
						"external_mcp_max_concurrent_per_server": map[string]interface{}{"type": "integer", "description": "per-server external MCP concurrency cap; 0 = default 2; negative = unlimited"},
						"external_mcp_max_concurrent_total":      map[string]interface{}{"type": "integer", "description": "external MCP global concurrency cap; 0 = default 16; negative = unlimited"},
						"external_mcp_circuit_failure_threshold": map[string]interface{}{"type": "integer", "description": "consecutive-failure circuit breaker threshold; 0 = default 3; negative = disabled"},
						"external_mcp_circuit_cooldown_seconds":  map[string]interface{}{"type": "integer", "description": "circuit breaker cooldown seconds; 0 = default 60"},
						"shell_no_output_timeout_seconds":        map[string]interface{}{"type": "integer", "description": "execute/exec no-output termination seconds"},
						"workspace_root_dir":                     map[string]interface{}{"type": "string", "description": "session working directory root"},
						"system_prompt_path":                     map[string]interface{}{"type": "string", "description": "single-agent system prompt file path"},
					},
				},
				"VisionConfig": map[string]interface{}{
					"type":        "object",
					"description": "vision analysis (the analyze_image MCP tool); the tool is registered when enabled and a valid model name is non-empty (it may be inherited from the selected channel)",
					"properties": map[string]interface{}{
						"enabled":                     map[string]interface{}{"type": "boolean", "description": "enable analyze_image"},
						"channel_id":                  map[string]interface{}{"type": "string", "description": "reused AI channel ID (ai.channels); leave empty to follow the default channel"},
						"model":                       map[string]interface{}{"type": "string", "description": "vision model name; leave empty to reuse the selected channel's model", "example": "qwen-vl-max"},
						"api_key":                     map[string]interface{}{"type": "string", "description": "API key; leave empty to reuse the selected channel's api_key"},
						"base_url":                    map[string]interface{}{"type": "string", "description": "Base URL; leave empty to reuse the selected channel's base_url"},
						"provider":                    map[string]interface{}{"type": "string", "description": "provider; leave empty to reuse the selected channel's provider"},
						"timeout_seconds":             map[string]interface{}{"type": "integer", "description": "VL call timeout (seconds)"},
						"max_image_bytes":             map[string]interface{}{"type": "integer", "description": "raw file size limit (bytes)"},
						"max_dimension":               map[string]interface{}{"type": "integer", "description": "long-edge scaled pixels"},
						"jpeg_quality":                map[string]interface{}{"type": "integer", "description": "JPEG quality 60-100"},
						"max_payload_bytes":           map[string]interface{}{"type": "integer", "description": "submit API size limit (bytes)"},
						"skip_preprocess_below_bytes": map[string]interface{}{"type": "integer", "description": "below this size and compliant, the original image can be uploaded as-is; 0 = always compress"},
						"detail":                      map[string]interface{}{"type": "string", "enum": []string{"low", "high", "auto"}, "description": "OpenAI-compatible image detail"},
					},
				},
				"AnalyzeImageToolCall": map[string]interface{}{
					"type":        "object",
					"description": "built-in MCP tool analyze_image: analyze a local image on the server and return plain text (captchas/UI/errors, etc.)",
					"properties": map[string]interface{}{
						"path": map[string]interface{}{
							"type":        "string",
							"description": "absolute image path or a path relative to the process working directory",
						},
						"question": map[string]interface{}{
							"type":        "string",
							"description": "optional: focus question; for captchas, 'output captcha characters only' is recommended",
						},
					},
					"required": []string{"path"},
				},
				"ExternalMCPConfig": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"enabled": map[string]interface{}{
							"type":        "boolean",
							"description": "enable",
						},
						"command": map[string]interface{}{
							"type":        "string",
							"description": "command",
						},
						"args": map[string]interface{}{
							"type":        "array",
							"description": "parameter list",
							"items": map[string]interface{}{
								"type": "string",
							},
						},
					},
				},
				"ExternalMCPResponse": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"config": map[string]interface{}{
							"$ref": "#/components/schemas/ExternalMCPConfig",
						},
						"status": map[string]interface{}{
							"type":        "string",
							"description": "status",
							"enum":        []string{"connected", "disconnected", "error", "disabled"},
						},
						"toolCount": map[string]interface{}{
							"type":        "integer",
							"description": "tool count",
						},
						"error": map[string]interface{}{
							"type":        "string",
							"description": "error message",
						},
					},
				},
				"AddOrUpdateExternalMCPRequest": map[string]interface{}{
					"type":     "object",
					"required": []string{"config"},
					"properties": map[string]interface{}{
						"config": map[string]interface{}{
							"$ref": "#/components/schemas/ExternalMCPConfig",
						},
					},
				},
				"AttackChain": map[string]interface{}{
					"type":        "object",
					"description": "attack chain data",
				},
				"MCPMessage": map[string]interface{}{
					"type":        "object",
					"description": "MCP message (JSON-RPC 2.0 compliant)",
					"required":    []string{"jsonrpc"},
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"description": "message ID, which may be a string, number, or null. Required for requests; may be omitted for notifications",
							"oneOf": []map[string]interface{}{
								{"type": "string"},
								{"type": "number"},
								{"type": "null"},
							},
							"example": "550e8400-e29b-41d4-a716-446655440000",
						},
						"method": map[string]interface{}{
							"type":        "string",
							"description": "Method name. Supported methods:\n- `initialize`: initialize the MCP connection\n- `tools/list`: list all available tools\n- `tools/call`: invoke a tool\n- `prompts/list`: list all prompt templates\n- `prompts/get`: get a prompt template\n- `resources/list`: list all resources\n- `resources/read`: read resource content\n- `sampling/request`: sampling request",
							"enum": []string{
								"initialize",
								"tools/list",
								"tools/call",
								"prompts/list",
								"prompts/get",
								"resources/list",
								"resources/read",
								"sampling/request",
							},
							"example": "tools/list",
						},
						"params": map[string]interface{}{
							"description": "method parameters (JSON object); the structure varies by method",
							"type":        "object",
						},
						"jsonrpc": map[string]interface{}{
							"type":        "string",
							"description": "JSON-RPC version, fixed to \"2.0\"",
							"enum":        []string{"2.0"},
							"example":     "2.0",
						},
					},
				},
				"MCPInitializeParams": map[string]interface{}{
					"type":     "object",
					"required": []string{"protocolVersion", "capabilities", "clientInfo"},
					"properties": map[string]interface{}{
						"protocolVersion": map[string]interface{}{
							"type":        "string",
							"description": "protocol version",
							"example":     "2024-11-05",
						},
						"capabilities": map[string]interface{}{
							"type":        "object",
							"description": "client capabilities",
						},
						"clientInfo": map[string]interface{}{
							"type":     "object",
							"required": []string{"name", "version"},
							"properties": map[string]interface{}{
								"name": map[string]interface{}{
									"type":        "string",
									"description": "client name",
									"example":     "MyClient",
								},
								"version": map[string]interface{}{
									"type":        "string",
									"description": "client version",
									"example":     "1.0.0",
								},
							},
						},
					},
				},
				"MCPCallToolParams": map[string]interface{}{
					"type":     "object",
					"required": []string{"name", "arguments"},
					"properties": map[string]interface{}{
						"name": map[string]interface{}{
							"type":        "string",
							"description": "tool name",
							"example":     "nmap",
						},
						"arguments": map[string]interface{}{
							"type":        "object",
							"description": "tool parameters (key-value pairs); specifics depend on the tool definition",
							"example": map[string]interface{}{
								"target": "192.168.1.1",
								"ports":  "80,443",
							},
						},
					},
				},
				"MCPResponse": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"id": map[string]interface{}{
							"description": "message ID (same as the id in the request)",
							"oneOf": []map[string]interface{}{
								{"type": "string"},
								{"type": "number"},
								{"type": "null"},
							},
						},
						"result": map[string]interface{}{
							"description": "method execution result (JSON object); structure depends on the method invoked",
							"type":        "object",
						},
						"error": map[string]interface{}{
							"type":        "object",
							"description": "error message (if execution failed)",
							"properties": map[string]interface{}{
								"code": map[string]interface{}{
									"type":        "integer",
									"description": "error code",
									"example":     -32600,
								},
								"message": map[string]interface{}{
									"type":        "string",
									"description": "error message",
									"example":     "Invalid Request",
								},
								"data": map[string]interface{}{
									"description": "error details (optional)",
								},
							},
						},
						"jsonrpc": map[string]interface{}{
							"type":        "string",
							"description": "JSON-RPC version",
							"example":     "2.0",
						},
					},
				},
			},
		},
		"security": []map[string]interface{}{
			{
				"bearerAuth": []string{},
			},
		},
		"paths": map[string]interface{}{
			"/api/auth/login": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"authentication"},
					"summary":     "user login",
					"description": "log in with password to obtain an auth token",
					"operationId": "login",
					"security":    []map[string]interface{}{},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/LoginRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "login successful",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/LoginResponse",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "wrong password",
						},
					},
				},
			},
			"/api/auth/logout": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"authentication"},
					"summary":     "user logout",
					"description": "log out the current session and invalidate the token",
					"operationId": "logout",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "logged out successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{
												"type":    "string",
												"example": "logged out",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/auth/change-password": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"authentication"},
					"summary":     "change password",
					"description": "change the login password; all sessions become invalid afterwards",
					"operationId": "changePassword",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/ChangePasswordRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "password changed successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{
												"type":    "string",
												"example": "password updated; log in again with the new password",
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "request parameter error",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/auth/validate": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"authentication"},
					"summary":     "validate token",
					"description": "verify whether the current token is valid",
					"operationId": "validateToken",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "token valid",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"token": map[string]interface{}{
												"type":        "string",
												"description": "Token",
											},
											"expires_at": map[string]interface{}{
												"type":        "string",
												"format":      "date-time",
												"description": "expiry time",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "token invalid or expired",
						},
					},
				},
			},
			"/api/conversations": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "create conversation",
					"description": "Create a new security testing conversation.\n**Important notes**:\n- ✅ The created conversation is **saved to the database immediately**\n- ✅ The frontend page **auto-refreshes** to show the new conversation\n- ✅ **Identical** to conversations created by the frontend\n**Two ways to create a conversation**:\n**Method 1 (recommended):** call `/api/agent` to send a message **without** the `conversationId` parameter; the system automatically creates a new conversation and sends the message. This is the simplest one-step approach.\n**Method 2:** call this endpoint to create an empty conversation first, then call `/api/agent` with the returned `conversationId` to send the message. Suitable when the conversation must exist before the message is sent.\n**Example**:\n```json\n{\n  \"title\": \"Web Application Security Testing\"\n}\n```",
					"operationId": "createConversation",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/CreateConversationRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "conversation created",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Conversation",
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "request parameter error",
						},
						"401": map[string]interface{}{
							"description": "unauthorized; a valid token is required",
						},
						"500": map[string]interface{}{
							"description": "internal server error",
						},
					},
				},
				"get": conversationListOperation(),
			},
			"/api/conversations/{id}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "view conversation details",
					"description": "get details of the specified conversation, including conversation info and the message list",
					"operationId": "getConversation",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/ConversationDetail",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "conversation does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized; a valid token is required",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "update conversation",
					"description": "update conversation title",
					"operationId": "updateConversation",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/UpdateConversationRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Conversation",
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "request parameter error",
						},
						"404": map[string]interface{}{
							"description": "conversation does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized; a valid token is required",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "delete conversation",
					"description": "Delete the specified conversation and its session data (messages, attack chains, etc.). **Vulnerability records are kept**; only their association with the session is removed. **This operation is irreversible**.",
					"operationId": "deleteConversation",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{
												"type":        "string",
												"description": "success message",
												"example":     "deleted successfully",
											},
										},
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "conversation does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized; a valid token is required",
						},
						"500": map[string]interface{}{
							"description": "internal server error",
						},
					},
				},
			},
			"/api/conversations/{id}/export": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "export full conversation process",
					"description": "streaming export of all messages and process details of the specified conversation as a consistency snapshot; returns a time-ordered Markdown attachment by default, or the full raw JSON via format=json",
					"operationId": "exportConversation",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
						{
							"name":        "format",
							"in":          "query",
							"required":    false,
							"description": "export format: md (default) or json",
							"schema": map[string]interface{}{
								"type":    "string",
								"enum":    []string{"md", "json"},
								"default": "md",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "file download",
							"content": map[string]interface{}{
								"text/markdown": map[string]interface{}{
									"schema": map[string]interface{}{"type": "string"},
								},
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{"$ref": "#/components/schemas/ConversationDetail"},
								},
							},
						},
						"400": map[string]interface{}{"description": "request parameter error"},
						"401": map[string]interface{}{"description": "unauthorized; a valid token is required"},
						"403": map[string]interface{}{"description": "no access"},
						"404": map[string]interface{}{"description": "conversation does not exist"},
						"500": map[string]interface{}{"description": "internal server error"},
					},
				},
			},
			"/api/conversations/{id}/project": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "set conversation's project",
					"description": "bind or unbind the conversation's project, used for the shared fact blackboard",
					"operationId": "setConversationProject",
					"parameters": []map[string]interface{}{
						{
							"name": "id", "in": "path", "required": true,
							"description": "conversation ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/SetConversationProjectRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "set successfully"},
						"400": map[string]interface{}{"description": "project does not exist or parameter error"},
						"404": map[string]interface{}{"description": "conversation does not exist"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/conversations/{id}/results": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "get conversation result",
					"description": "get the specified conversation's execution results, including messages, vulnerabilities, and execution results",
					"operationId": "getConversationResults",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/ConversationResults",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "conversation or result does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized; a valid token is required",
						},
					},
				},
			},
			"/api/agent": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "send message and get AI reply (Pi single-agent, non-streaming)",
					"description": "Send a message to the AI and get a reply (non-streaming). The **Pi** native runtime executes the single-agent MCP tool chain, handing tool calls back to the Go gateway. Does **not** depend on `multi_agent.enabled`; `multi_agent.skills` / `multi_agent.runtime` etc. take effect when they match the multi-agent main agent. Supports `webshellConnectionId`, roles, and attachments.",
					"operationId": "sendMessageAgentSingleAgent",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"message":              map[string]interface{}{"type": "string"},
										"conversationId":       map[string]interface{}{"type": "string"},
										"role":                 map[string]interface{}{"type": "string"},
										"webshellConnectionId": map[string]interface{}{"type": "string"},
										"finalization":         finalizationRequestSchema,
									},
									"required": []string{"message"},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "Succeeded. Only finalized=true means a successful final reply; with finalized=false, response is an incomplete/blocked note.",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{"$ref": "#/components/schemas/AgentChatResponse"},
								},
							},
						},
						"400": map[string]interface{}{"description": "parameter error"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"500": map[string]interface{}{"description": "execution failed"},
					},
				},
			},
			"/api/agent/stream": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "send message and get AI reply (Pi single-agent, SSE)",
					"description": "Send a message to the AI and get a streaming reply (SSE). Executed by the Agent **single-agent** ADK; event types match the multi-agent stream (including `tool_call` / `response_delta` / `thinking`, etc.). `response_start` / `response_delta` are candidate/interim output only; only `type: response` with `data.finalized=true` means a successful final reply. When completed execution evidence is missing, `finalization_auto_continue` may be sent first, meaning the server continues without injection based on the existing trace. When `data.finalized=false`, message is an incomplete/blocked note. Does **not** depend on `multi_agent.enabled`.",
					"operationId": "sendMessageAgentSingleAgentStream",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"message":              map[string]interface{}{"type": "string"},
										"conversationId":       map[string]interface{}{"type": "string"},
										"role":                 map[string]interface{}{"type": "string"},
										"webshellConnectionId": map[string]interface{}{"type": "string"},
										"finalization":         finalizationRequestSchema,
									},
									"required": []string{"message"},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "text/event-stream（SSE）",
							"content": map[string]interface{}{
								"text/event-stream": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "string",
										"description": "SSE stream. The terminal response event's data includes finalized, finalizable, status, completionReason, evidenceVerified, evidenceRefs, pendingExecutionIds, and missingChecks; process events may include finalization_auto_continue.",
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/multi-agent": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "send message and get AI reply (Agent multi-agent, non-streaming)",
					"description": "Same request body as `POST /api/agent`, but executed by the **Pi** multi-agent. Orchestration is specified by the request body's `orchestration` (`deep` | `plan_execute` | `supervisor`), defaulting to `deep`. **Prerequisite**: `multi_agent.enabled: true`; returns a 404 JSON when not enabled. Supports `webshellConnectionId`.",
					"operationId": "sendMessageMultiAgent",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"message": map[string]interface{}{
											"type":        "string",
											"description": "message to send (required)",
										},
										"conversationId": map[string]interface{}{
											"type":        "string",
											"description": "conversation ID (optional; a new one is created if omitted)",
										},
										"role": map[string]interface{}{
											"type":        "string",
											"description": "role name (optional)",
										},
										"webshellConnectionId": map[string]interface{}{
											"type":        "string",
											"description": "WebShell connection ID (optional; same streaming behavior as the Agent single/multi-agent)",
										},
										"finalization": finalizationRequestSchema,
										"orchestration": map[string]interface{}{
											"type":        "string",
											"description": "agent preset orchestration: deep | plan_execute | supervisor; default deep",
											"enum":        []string{"deep", "plan_execute", "supervisor"},
										},
										"agentProfile": map[string]interface{}{
											"type":        "string",
											"description": "orchestration configuration (main agent ID; see GET /api/multi-agent/profiles). When omitted, the conversation's saved selection is used; an empty string means the project default or the mode's default main agent. When specified, its orchestration mode overrides orchestration, and only sub-agents in its allowlist may be delegated.",
										},
									},
									"required": []string{"message"},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "Succeeded. Only finalized=true means a successful final reply; with finalized=false, response is an incomplete/blocked note.",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{"$ref": "#/components/schemas/AgentChatResponse"},
								},
							},
						},
						"400": map[string]interface{}{"description": "parameter error"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "multi-agent not enabled or conversation does not exist"},
						"500": map[string]interface{}{"description": "execution failed"},
					},
				},
			},
			"/api/multi-agent/stream": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "send message and get AI reply (Agent multi-agent, SSE)",
					"description": "Same as `POST /api/agent/stream`; executed by the Agent multi-agent. `orchestration` specifies deep / plan_execute / supervisor, default deep. `response_start` / `response_delta` are candidate/interim output only; only `type: response` with `data.finalized=true` means a successful final reply. When completed execution evidence is missing, `finalization_auto_continue` may be sent first, meaning the server continues without injection based on the existing trace. **Prerequisite**: `multi_agent.enabled: true`; when not enabled, the SSE stream starts with `type: error` followed by `done`. Supports `webshellConnectionId`.",
					"operationId": "sendMessageMultiAgentStream",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"message":              map[string]interface{}{"type": "string"},
										"conversationId":       map[string]interface{}{"type": "string"},
										"role":                 map[string]interface{}{"type": "string"},
										"webshellConnectionId": map[string]interface{}{"type": "string"},
										"finalization":         finalizationRequestSchema,
										"orchestration": map[string]interface{}{
											"type":        "string",
											"description": "deep | plan_execute | supervisor; default deep",
											"enum":        []string{"deep", "plan_execute", "supervisor"},
										},
									},
									"required": []string{"message"},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "text/event-stream（SSE）",
							"content": map[string]interface{}{
								"text/event-stream": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "string",
										"description": "SSE stream. The terminal response event's data includes finalized, finalizable, status, completionReason, evidenceVerified, evidenceRefs, pendingExecutionIds, and missingChecks; process events may include finalization_auto_continue.",
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/agent-loop/cancel": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "cancel task",
					"description": "cancel running Agent Loop tasks",
					"operationId": "cancelAgentLoop",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/CancelAgentLoopRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "cancellation request submitted",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"status": map[string]interface{}{
												"type":    "string",
												"example": "cancelling",
											},
											"conversationId": map[string]interface{}{
												"type":        "string",
												"description": "conversation ID",
											},
											"message": map[string]interface{}{
												"type":    "string",
												"example": "Cancellation submitted; the task will stop after the current step completes.",
											},
										},
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "no running task found",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/agent-loop/tasks": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "list running tasks",
					"description": "get all running Agent Loop tasks",
					"operationId": "listAgentTasks",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"tasks": map[string]interface{}{
												"type":        "array",
												"description": "task list",
												"items": map[string]interface{}{
													"$ref": "#/components/schemas/AgentTask",
												},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/agent-loop/tasks/completed": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation interaction"},
					"summary":     "list completed tasks",
					"description": "get recent Agent Loop task history",
					"operationId": "listCompletedTasks",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"tasks": map[string]interface{}{
												"type":        "array",
												"description": "completed task list",
												"items": map[string]interface{}{
													"$ref": "#/components/schemas/AgentTask",
												},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/batch-tasks": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "create batch task queue",
					"description": "create a batch task queue containing multiple tasks",
					"operationId": "createBatchQueue",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/BatchTaskRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"queueId": map[string]interface{}{
												"type":        "string",
												"description": "queue ID",
											},
											"queue": map[string]interface{}{
												"$ref": "#/components/schemas/BatchQueue",
											},
											"started": map[string]interface{}{
												"type":        "boolean",
												"description": "whether execution started immediately",
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "request parameter error",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"get": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "list batch task queues",
					"description": "get all batch task queues",
					"operationId": "listBatchQueues",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"queues": map[string]interface{}{
												"type":        "array",
												"description": "queue list",
												"items": map[string]interface{}{
													"$ref": "#/components/schemas/BatchQueue",
												},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/batch-tasks/{queueId}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "get batch task queue",
					"description": "get details of the specified batch task queue",
					"operationId": "getBatchQueue",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/BatchQueue",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "queue does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "delete batch task queue",
					"description": "delete the specified batch task queue",
					"operationId": "deleteBatchQueue",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "queue does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/batch-tasks/{queueId}/start": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "start batch task queue",
					"description": "start executing the tasks in the batch task queue",
					"operationId": "startBatchQueue",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "started successfully",
						},
						"404": map[string]interface{}{
							"description": "queue does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/batch-tasks/{queueId}/pause": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "pause batch task queue",
					"description": "pause the running batch task queue",
					"operationId": "pauseBatchQueue",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "paused successfully",
						},
						"404": map[string]interface{}{
							"description": "queue does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/batch-tasks/{queueId}/tasks": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "add task to queue",
					"description": "Submit new tasks to the batch task queue. Tasks are appended to the tail and executed in queue order. Each task creates an independent conversation with full status tracking.\n**Task format**:\nThe task content is a string describing the security testing task to execute. For example:\n- \"scan http://example.com for SQL injection\"\n- \"perform a port scan on 192.168.1.1\"\n- \"detect XSS vulnerabilities at https://target.com\"\n**Usage example**:\n```json\n{\n  \"task\": \"scan http://example.com for SQL injection\"\n}\n```",
					"operationId": "addBatchTask",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"task"},
									"properties": map[string]interface{}{
										"task": map[string]interface{}{
											"type":        "string",
											"description": "task content describing the security test to run (required)",
											"example":     "scan http://example.com for SQL injection vulnerabilities",
										},
									},
								},
								"examples": map[string]interface{}{
									"sqlInjection": map[string]interface{}{
										"summary":     "SQL injection scan",
										"description": "scan the target website for SQL injection vulnerabilities",
										"value": map[string]interface{}{
											"task": "scan http://example.com for SQL injection vulnerabilities",
										},
									},
									"portScan": map[string]interface{}{
										"summary":     "port scan",
										"description": "port scan the target IP",
										"value": map[string]interface{}{
											"task": "port scan 192.168.1.1",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "added successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"taskId": map[string]interface{}{
												"type":        "string",
												"description": "newly added task ID",
											},
											"message": map[string]interface{}{
												"type":        "string",
												"description": "success message",
												"example":     "task added to queue",
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "request parameter error (e.g. task is empty)",
						},
						"404": map[string]interface{}{
							"description": "queue does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/batch-tasks/{queueId}/tasks/{taskId}": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "update batch task",
					"description": "update the specified task in the batch task queue",
					"operationId": "updateBatchTask",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
						{
							"name":        "taskId",
							"in":          "path",
							"required":    true,
							"description": "task ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"task": map[string]interface{}{
											"type":        "string",
											"description": "task content",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
						},
						"404": map[string]interface{}{
							"description": "task does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"batch tasks"},
					"summary":     "delete batch task",
					"description": "delete the specified task from the batch task queue",
					"operationId": "deleteBatchTask",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
						{
							"name":        "taskId",
							"in":          "path",
							"required":    true,
							"description": "task ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "task does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/assets/import": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"asset management"},
					"summary":     "batch import assets",
					"description": "Add assets, or dedup-update by 'target + port + protocol'. Accepts JSON, not XLSX/CSV files directly; up to 100,000 records per call; requires asset:write permission.",
					"operationId": "importAssets",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{"$ref": "#/components/schemas/AssetImportRequest"},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "import completed",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{"$ref": "#/components/schemas/AssetImportResult"},
								},
							},
						},
						"400": map[string]interface{}{"description": "count or asset field validation failed"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"403": map[string]interface{}{"description": "missing asset:write permission or no access to the specified project"},
						"500": map[string]interface{}{"description": "import transaction failed"},
					},
				},
			},
			"/api/projects": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"project management"},
					"summary":     "list projects",
					"operationId": "listProjects",
					"parameters": []map[string]interface{}{
						{"name": "status", "in": "query", "schema": map[string]interface{}{"type": "string", "enum": []string{"active", "archived"}}},
						{"name": "limit", "in": "query", "schema": map[string]interface{}{"type": "integer", "default": 200}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "project list"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"project management"},
					"summary":     "create project",
					"operationId": "createProject",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"name":         map[string]interface{}{"type": "string"},
										"description":  map[string]interface{}{"type": "string"},
										"scope_json":   map[string]interface{}{"type": "string"},
										"lessons_mode": map[string]interface{}{"type": "string", "enum": []string{"off", "shadow", "inject"}, "default": "off"},
									},
									"required": []string{"name"},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "created successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/projects/{id}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "get project", "operationId": "getProject",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "project details"}},
				},
				"put": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "update project", "operationId": "updateProject",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "updated successfully"}},
				},
				"delete": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "delete project", "operationId": "deleteProject",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"description": "permanently delete the project along with its conversations, vulnerabilities, deep assessments, project data, and server working directory.",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "project and files deleted"},
						"202": map[string]interface{}{"description": "project deleted; the server will retry file cleanup"},
						"403": map[string]interface{}{"description": "no permission to delete the project or other users' linked resources"},
						"404": map[string]interface{}{"description": "project does not exist"},
						"409": map[string]interface{}{"description": "project still has running tasks"},
					},
				},
			},
			"/api/projects/{id}/knowledge": projectKnowledgePath(),
			"/api/projects/{id}/lessons": map[string]interface{}{
				"get": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "list project disposition experience", "operationId": "listProjectLessons",
					"description": "with vulnerability read permission, the response includes vulnerability_type and summary fields backed by readable evidence.",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "project experience and current recording mode"},
						"403": map[string]interface{}{"description": "missing project read permission"},
						"404": map[string]interface{}{"description": "project does not exist"},
					},
				},
			},
			"/api/projects/{id}/lessons/extract": map[string]interface{}{
				"post": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "distill or update project disposition experience", "operationId": "extractProjectLessons",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"204": map[string]interface{}{"description": "distillation completed"},
						"403": map[string]interface{}{"description": "missing project edit permission"},
						"404": map[string]interface{}{"description": "project does not exist"},
						"409": map[string]interface{}{"description": "project experience record closed"},
					},
				},
			},
			"/api/projects/{id}/facts": map[string]interface{}{
				"get": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "list facts or get by key", "operationId": "listProjectFacts",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "fact_key", "in": "query", "schema": map[string]interface{}{"type": "string"}},
						{"name": "include_links", "in": "query", "schema": map[string]interface{}{"type": "boolean"}},
						{"name": "include_link_counts", "in": "query", "schema": map[string]interface{}{"type": "boolean"}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "fact list or single one (may include link_counts / outgoing_links)"}},
				},
				"post": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "create/update facts", "operationId": "upsertProjectFactREST",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"fact_key": map[string]interface{}{"type": "string"},
										"summary":  map[string]interface{}{"type": "string"},
										"links": map[string]interface{}{
											"type": "array",
											"items": map[string]interface{}{
												"type": "object",
												"properties": map[string]interface{}{
													"to":   map[string]interface{}{"type": "string"},
													"type": map[string]interface{}{"type": "string"},
												},
											},
										},
										"links_text": map[string]interface{}{"type": "string", "description": "type: fact_key, one per line"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "success"}},
				},
			},
			"/api/projects/{id}/fact-graph": map[string]interface{}{
				"get": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "get project fact attack path graph", "operationId": "getProjectFactGraph",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "view", "in": "query", "schema": map[string]interface{}{"type": "string", "enum": []string{"path", "full"}, "default": "path"}},
						{"name": "exclude_deprecated", "in": "query", "schema": map[string]interface{}{"type": "boolean", "default": true}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "nodes + edges"}},
				},
			},
			"/api/projects/{id}/fact-edges": map[string]interface{}{
				"get": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "list all project fact edges", "operationId": "listProjectFactEdges",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "edge list"}},
				},
				"post": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "add fact edge", "operationId": "createProjectFactEdge",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"source_fact_key", "target_fact_key", "edge_type"},
									"properties": map[string]interface{}{
										"source_fact_key": map[string]interface{}{"type": "string"},
										"target_fact_key": map[string]interface{}{"type": "string"},
										"edge_type":       map[string]interface{}{"type": "string"},
										"confidence":      map[string]interface{}{"type": "string"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "edge created"}},
				},
			},
			"/api/projects/{id}/fact-edges/{edgeId}": map[string]interface{}{
				"delete": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "delete fact edge", "operationId": "deleteProjectFactEdge",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "edgeId", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "deleted successfully"}},
				},
			},
			"/api/projects/{id}/promote-attack-chain/{conversationId}": map[string]interface{}{
				"post": map[string]interface{}{
					"tags": []string{"project management"}, "summary": "distill the conversation attack chain into the project fact graph", "operationId": "promoteAttackChainToProject",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "conversationId", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{"200": map[string]interface{}{"description": "distillation results (facts/edges/graph)"}},
				},
			},
			"/api/conversations/{id}/archive": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "archive or restore conversation",
					"description": "soft-archive or restore the specified conversation, hiding list noise while fully preserving messages, execution receipts, and project evidence links",
					"operationId": "setConversationArchived",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"archived"},
									"properties": map[string]interface{}{
										"archived": map[string]interface{}{"type": "boolean"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "updated successfully"},
						"400": map[string]interface{}{"description": "request parameter error"},
						"404": map[string]interface{}{"description": "conversation does not exist"},
						"409": map[string]interface{}{"description": "conversation is executing"},
					},
				},
			},
			"/api/conversations/batch-archive": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "batch archive, restore, or summarize-to-ledger and archive conversations",
					"description": "supports batch archive/restore of conversations, plus optionally invoking the currently configured model to distill non-vulnerability insights and tested routes into the project ledger before archiving",
					"operationId": "batchArchiveConversations",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"ids"},
									"properties": map[string]interface{}{
										"ids":         map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
										"archived":    map[string]interface{}{"type": "boolean", "default": true},
										"summarize":   map[string]interface{}{"type": "boolean", "default": false},
										"projectId":   map[string]interface{}{"type": "string"},
										"aiChannelId": map[string]interface{}{"type": "string"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "batch operation completed"},
						"400": map[string]interface{}{"description": "request parameter error"},
					},
				},
			},
			"/api/conversations/{id}/archive-ledger/preview": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "preview candidate entries for distilling the conversation into the project ledger",
					"description": "invoke the currently configured model to distill the session's environment/asset profiles, authentication traits, and excluded negative routes, returning a preview of pending ledger entries (nothing written)",
					"operationId": "previewConversationArchiveLedger",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "distillation preview result"},
						"400": map[string]interface{}{"description": "request parameter error"},
						"403": map[string]interface{}{"description": "missing conversation read or target project write permission"},
					},
				},
			},
			"/api/conversations/{id}/archive-ledger/commit": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation management"},
					"summary":     "submit a project ledger entry and optionally archive the conversation",
					"description": "write approved (or auto-distilled) ledger entries into the project fact blackboard and asset link records, optionally archiving the source conversation",
					"operationId": "commitConversationArchiveLedger",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "ledger write and archive result"},
						"400": map[string]interface{}{"description": "request parameter error"},
						"403": map[string]interface{}{"description": "missing target project write permission"},
						"409": map[string]interface{}{"description": "conversation is executing"},
					},
				},
			},
			"/api/deep-assessments/{id}/sync-ledger": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"task management"},
					"summary":     "sync the deep assessment coverage ledger and archive step sessions",
					"description": "consolidate the coverage ledger records excluded or not found by the deep assessment, together with closed hypotheses, into project test/* ledger facts, and archive the completed step execution sessions",
					"operationId": "syncDeepAssessmentProjectLedger",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "sync and archive results"},
						"403": map[string]interface{}{"description": "insufficient permission"},
						"409": map[string]interface{}{"description": "the assessment is still running or has steps pending verification"},
					},
				},
			},
			"/api/vulnerabilities": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "list vulnerabilities",
					"description": "get the vulnerability list; supports pagination and filtering",
					"operationId": "listVulnerabilities",
					"parameters": []map[string]interface{}{
						vulnerabilityArchiveParameter,
						{
							"name":        "limit",
							"in":          "query",
							"required":    false,
							"description": "entries per page",
							"schema": map[string]interface{}{
								"type":    "integer",
								"default": 20,
								"minimum": 1,
								"maximum": 100,
							},
						},
						{
							"name":        "offset",
							"in":          "query",
							"required":    false,
							"description": "offset",
							"schema": map[string]interface{}{
								"type":    "integer",
								"default": 0,
								"minimum": 0,
							},
						},
						{
							"name":        "page",
							"in":          "query",
							"required":    false,
							"description": "page number (either this or offset)",
							"schema": map[string]interface{}{
								"type":    "integer",
								"minimum": 1,
							},
						},
						{
							"name":        "id",
							"in":          "query",
							"required":    false,
							"description": "vulnerability ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
						{
							"name":        "conversation_id",
							"in":          "query",
							"required":    false,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
						{
							"name":        "project_id",
							"in":          "query",
							"required":    false,
							"description": "project ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
						{
							"name":        "severity",
							"in":          "query",
							"required":    false,
							"description": "severity",
							"schema": map[string]interface{}{
								"type": "string",
								"enum": []string{"critical", "high", "medium", "low", "info"},
							},
						},
						{
							"name":        "status",
							"in":          "query",
							"required":    false,
							"description": "status",
							"schema": map[string]interface{}{
								"type": "string",
								"enum": []string{"open", "closed", "fixed"},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/ListVulnerabilitiesResponse",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "create a vulnerability",
					"description": "create a new vulnerability record",
					"operationId": "createVulnerability",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/CreateVulnerabilityRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Vulnerability",
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/vulnerabilities/stats": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "get vulnerability statistics",
					"description": "get vulnerability statistics",
					"operationId": "getVulnerabilityStats",
					"parameters":  []map[string]interface{}{vulnerabilityArchiveParameter},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/VulnerabilityStats",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/vulnerabilities/{id}/archive": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "archive or restore a single vulnerability",
					"description": "update the vulnerability's individual archive state. When the owning project is archived, the vulnerability stays archived with the project.",
					"operationId": "setVulnerabilityArchived",
					"parameters": []map[string]interface{}{{
						"name": "id", "in": "path", "required": true,
						"schema": map[string]interface{}{"type": "string"},
					}},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{"application/json": map[string]interface{}{
							"schema": map[string]interface{}{
								"type": "object", "required": []string{"archived"},
								"properties": map[string]interface{}{"archived": map[string]interface{}{"type": "boolean"}},
							},
						}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "the archive state was saved"},
						"400": map[string]interface{}{"description": "the archived field is missing or invalid"},
						"404": map[string]interface{}{"description": "vulnerability does not exist"},
					},
				},
			},
			"/api/vulnerabilities/{id}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "get vulnerabilities",
					"description": "get the details of the specified vulnerability",
					"operationId": "getVulnerability",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "vulnerability ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Vulnerability",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "vulnerability does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "update a vulnerability",
					"description": "update vulnerability information",
					"operationId": "updateVulnerability",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "vulnerability ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/UpdateVulnerabilityRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Vulnerability",
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"404": map[string]interface{}{
							"description": "vulnerability does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Vulnerability Management"},
					"summary":     "delete a vulnerability",
					"description": "delete the specified vulnerability",
					"operationId": "deleteVulnerability",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "vulnerability ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "vulnerability does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/roles": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Role Management"},
					"summary":     "list roles",
					"description": "get all security testing roles",
					"operationId": "getRoles",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"roles": map[string]interface{}{
												"type":        "array",
												"description": "role list",
												"items": map[string]interface{}{
													"$ref": "#/components/schemas/RoleConfig",
												},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Role Management"},
					"summary":     "create a role",
					"description": "create a new security testing role",
					"operationId": "createRole",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/RoleConfig",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/roles/{name}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Role Management"},
					"summary":     "get a role",
					"description": "get the details of the specified role",
					"operationId": "getRole",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "role name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"role": map[string]interface{}{
												"$ref": "#/components/schemas/RoleConfig",
											},
										},
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "the role does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Role Management"},
					"summary":     "update a role",
					"description": "update the specified role's configuration",
					"operationId": "updateRole",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "role name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/RoleConfig",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"404": map[string]interface{}{
							"description": "the role does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Role Management"},
					"summary":     "delete a role",
					"description": "delete the specified role",
					"operationId": "deleteRole",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "role name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "the role does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/skills": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "list skills",
					"description": "list all skills; supports pagination and search",
					"operationId": "getSkills",
					"parameters": []map[string]interface{}{
						{
							"name":        "limit",
							"in":          "query",
							"required":    false,
							"description": "entries per page",
							"schema": map[string]interface{}{
								"type":    "integer",
								"default": 20,
							},
						},
						{
							"name":        "offset",
							"in":          "query",
							"required":    false,
							"description": "offset",
							"schema": map[string]interface{}{
								"type":    "integer",
								"default": 0,
							},
						},
						{
							"name":        "search",
							"in":          "query",
							"required":    false,
							"description": "search keyword",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"skills": map[string]interface{}{
												"type":        "array",
												"description": "skills list",
												"items": map[string]interface{}{
													"$ref": "#/components/schemas/Skill",
												},
											},
											"total": map[string]interface{}{
												"type":        "integer",
												"description": "total count",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "create a skill",
					"description": "create a new skill",
					"operationId": "createSkill",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/CreateSkillRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/skills/stats": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "get skill statistics",
					"description": "get skill call statistics",
					"operationId": "getSkillStats",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "object",
										"description": "statistics",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "clear skill statistics",
					"description": "clear all skill call statistics",
					"operationId": "clearSkillStats",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "cleared successfully",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/skills/{name}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "get a skill",
					"description": "get the details of the specified skill",
					"operationId": "getSkill",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "skill name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Skill",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "the skill does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "update a skill",
					"description": "update the skill information",
					"operationId": "updateSkill",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "skill name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/UpdateSkillRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"404": map[string]interface{}{
							"description": "the skill does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "delete a skill",
					"description": "delete the specified skill",
					"operationId": "deleteSkill",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "skill name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "the skill does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/skills/{name}/bound-roles": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "get the bound role",
					"description": "get all roles using the specified skill",
					"operationId": "getSkillBoundRoles",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "skill name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"roles": map[string]interface{}{
												"type":        "array",
												"description": "role list",
												"items": map[string]interface{}{
													"type": "string",
												},
											},
										},
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "the skill does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/skills/{name}/stats": map[string]interface{}{
				"delete": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "clear skill statistics",
					"description": "clear call statistics for the specified skill",
					"operationId": "clearSkillStatsByName",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "skill name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "cleared successfully",
						},
						"404": map[string]interface{}{
							"description": "the skill does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/monitor": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "get monitoring information",
					"description": "get tool execution monitoring information; supports pagination and filtering",
					"operationId": "monitor",
					"parameters": []map[string]interface{}{
						{
							"name":        "page",
							"in":          "query",
							"required":    false,
							"description": "page number",
							"schema": map[string]interface{}{
								"type":    "integer",
								"default": 1,
								"minimum": 1,
							},
						},
						{
							"name":        "page_size",
							"in":          "query",
							"required":    false,
							"description": "entries per page",
							"schema": map[string]interface{}{
								"type":    "integer",
								"default": 20,
								"minimum": 1,
								"maximum": 100,
							},
						},
						{
							"name":        "status",
							"in":          "query",
							"required":    false,
							"description": "status filter",
							"schema": map[string]interface{}{
								"type": "string",
								"enum": []string{"queued", "running", "completed", "failed", "cancelled", "hard_timeout", "orphaned"},
							},
						},
						{
							"name":        "tool",
							"in":          "query",
							"required":    false,
							"description": "tool name filter (partial match supported)",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/MonitorResponse",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/monitor/execution/{id}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "get execution records",
					"description": "get the details of the specified execution record",
					"operationId": "getExecution",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "execution ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/ToolExecution",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "the execution record does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "delete an execution record",
					"description": "delete the specified execution record",
					"operationId": "deleteExecution",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "execution ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "the execution record does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/monitor/execution/{id}/cancel": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "cancel the in-flight tool execution",
					"description": "send a context cancellation signal to the in-process MCP tool call; the parent conversation or multi-step task can continue. Returns 404 if the execution already finished or is not running in this process.",
					"operationId": "cancelExecution",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "execution ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": false,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"note": map[string]interface{}{
											"type":        "string",
											"description": "optional. When non-empty, merged with the tool's returned output and given to the model, with a \"user termination note\" heading to distinguish it from the original command-line text",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "the termination signal was sent",
						},
						"400": map[string]interface{}{
							"description": "the request body is not valid JSON",
						},
						"404": map[string]interface{}{
							"description": "no in-flight tool execution found",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/monitor/executions": map[string]interface{}{
				"delete": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "batch-delete execution records",
					"description": "batch-delete execution records",
					"operationId": "deleteExecutions",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/monitor/stats": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "get statistics",
					"description": "get tool execution statistics",
					"operationId": "getStats",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "object",
										"description": "statistics",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/system/update/source": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "configure the update source (which repository this installation updates from)",
					"description": "Write the update source into the update section of config.yaml: a single repo field (repository address); updates follow that repository's default branch. Leave empty (or write an empty string) = return to the official repository https://github.com/Sycun/CyberStrikeAI.git. The address allowlist covers https/http/ssh/git/file:// and local absolute paths (git ext:: transports execute commands and are always rejected).",
					"operationId": "saveUpdateSource",
					"requestBody": map[string]interface{}{
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"repo": map[string]interface{}{"type": "string", "description": "update source repository address; leave empty = official repository"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "saved (returns the configured value and the official default address)"},
						"400": map[string]interface{}{"description": "the repository address is invalid"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/system/update/adopt": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "adopt a non-git directory into the update source",
					"description": "Unpack/adopt the installed directory into the configured update source (unset = the official repository): without confirm this is a side-effect-free preview (fetch in a temp repo, listing the files the target version would replace and the operator content that would be kept); with confirm=true it runs asynchronously (202 + job_id, poll /api/system/update/job): operator content is stashed before landing the update source's default branch and restored afterwards, with replaced files fully backed up to .update-backup/<timestamp>/overwritten/. Returns 409 when the directory is already a git worktree (use one-click update instead of onboarding).",
					"operationId": "adoptUpdateSource",
					"requestBody": map[string]interface{}{
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"confirm": map[string]interface{}{"type": "boolean", "description": "false/omitted = preview only; true = confirm execution"},
										"restart": map[string]interface{}{"type": "boolean", "description": "after a successful onboarding and build, automatically switch to the new binary; requires canRestart, default false"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "preview result (plan: the list and total count of files that will be replaced/kept)"},
						"202": map[string]interface{}{"description": "the onboarding task was accepted; returns a job_id"},
						"400": map[string]interface{}{"description": "the update source address is invalid, or a restart was requested but this launch has no restart hook"},
						"409": map[string]interface{}{"description": "the directory is already a git worktree; or a task is in progress"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/config": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "get the configuration",
					"description": "get the system configuration",
					"operationId": "getConfig",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/ConfigResponse",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "update the configuration",
					"description": "update the system configuration",
					"operationId": "updateConfig",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/UpdateConfigRequest",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/storage/meta": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Storage Cleanup"},
					"summary":     "get the storage cleanup policy",
					"description": "return the auto-cleanup switch, interval, grace window, and the enabled state and retention days of every cleanup category",
					"operationId": "getStorageMeta",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
						"403": map[string]interface{}{
							"description": "requires the storage:read permission",
						},
					},
				},
			},
			"/api/storage/status": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Storage Cleanup"},
					"summary":     "get workspace usage",
					"description": "return filesystem capacity (including inodes) plus per-category usage and reclaimable amounts; results are cached with a short TTL",
					"operationId": "getStorageStatus",
					"parameters": []interface{}{
						map[string]interface{}{
							"name":        "refresh",
							"in":          "query",
							"description": "when true, force directory re-traversal and bypass the cache",
							"required":    false,
							"schema":      map[string]interface{}{"type": "boolean"},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
						"403": map[string]interface{}{
							"description": "requires the storage:read permission",
						},
					},
				},
			},
			"/api/storage/cleanup": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Storage Cleanup"},
					"summary":     "preview or execute workspace cleanup",
					"description": "by default dry_run=true only counts without deleting; real deletion requires dry_run=false and confirm=true together. Only enabled categories are processed, and only one run may execute at a time",
					"operationId": "runStorageCleanup",
					"requestBody": map[string]interface{}{
						"required": false,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"dry_run": map[string]interface{}{
											"type":        "boolean",
											"description": "when omitted, treated as true",
										},
										"confirm": map[string]interface{}{
											"type":        "boolean",
											"description": "must be true when dry_run=false",
										},
										"categories": map[string]interface{}{
											"type":        "array",
											"description": "restrict to categories; omitting means all enabled categories",
											"items":       map[string]interface{}{"type": "string"},
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "execution finished (or the preview finished)",
						},
						"400": map[string]interface{}{
							"description": "confirm is missing or the category key is not registered",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
						"403": map[string]interface{}{
							"description": "requires storage:write permission",
						},
						"409": map[string]interface{}{
							"description": "a cleanup round is already running",
						},
					},
				},
			},
			"/api/config/tools": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "get tool configuration",
					"description": "get the configuration of all tools",
					"operationId": "getTools",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "array",
										"description": "tool configuration list",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/config/apply": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "apply the configuration",
					"description": "apply configuration changes",
					"operationId": "applyConfig",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "applied successfully",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/external-mcp": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "list external MCPs",
					"description": "get all external MCP configurations and statuses",
					"operationId": "getExternalMCPs",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"servers": map[string]interface{}{
												"type":        "object",
												"description": "MCP server configuration",
												"additionalProperties": map[string]interface{}{
													"$ref": "#/components/schemas/ExternalMCPResponse",
												},
											},
											"stats": map[string]interface{}{
												"type":        "object",
												"description": "statistics",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/external-mcp/stats": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "get external MCP statistics",
					"description": "get external MCP statistics",
					"operationId": "getExternalMCPStats",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "object",
										"description": "statistics",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/external-mcp/{name}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "get the external MCP",
					"description": "get the configuration and status of the specified external MCP",
					"operationId": "getExternalMCP",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "MCP name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/ExternalMCPResponse",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "the MCP does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "add or update the external MCP",
					"description": "Add a new external MCP configuration or update an existing one.\n**Transport**:\nTwo transport types are supported:\n**1. stdio (standard input/output)**:\n```json\n{\n  \"config\": {\n    \"enabled\": true,\n    \"command\": \"node\",\n    \"args\": [\"/path/to/mcp-server.js\"],\n    \"env\": {}\n  }\n}\n```\n**2. sse (Server-Sent Events)**:\n```json\n{\n  \"config\": {\n    \"enabled\": true,\n    \"transport\": \"sse\",\n    \"url\": \"http://127.0.0.1:8080/sse\",\n    \"timeout\": 30\n  }\n}\n```\n**Configuration parameters**:\n- `enabled`: whether to enable (boolean, required)\n- `command`: command (required in stdio mode, e.g. \"node\", \"python\")\n- `args`: command argument array (required in stdio mode)\n- `env`: environment variables (object, optional)\n- `transport`: transport type (\"stdio\" or \"sse\", required in sse mode)\n- `url`: SSE endpoint URL (required in sse mode)\n- `timeout`: timeout in seconds (optional, default 30)\n- `description`: description (optional)",
					"operationId": "addOrUpdateExternalMCP",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "MCP name (unique identifier)",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/AddOrUpdateExternalMCPRequest",
								},
								"examples": map[string]interface{}{
									"stdio": map[string]interface{}{
										"summary":     "stdio mode configuration",
										"description": "connect to the external MCP server over standard input/output",
										"value": map[string]interface{}{
											"config": map[string]interface{}{
												"enabled":     true,
												"command":     "node",
												"args":        []string{"/path/to/mcp-server.js"},
												"env":         map[string]interface{}{},
												"timeout":     30,
												"description": "Node.js MCP server",
											},
										},
									},
									"sse": map[string]interface{}{
										"summary":     "SSE mode configuration",
										"description": "connect to the external MCP server using Server-Sent Events",
										"value": map[string]interface{}{
											"config": map[string]interface{}{
												"enabled":     true,
												"transport":   "sse",
												"url":         "http://127.0.0.1:8082/sse",
												"timeout":     30,
												"description": "SSE MCP server",
											},
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "operation succeeded",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{
												"type":    "string",
												"example": "the external MCP configuration was saved",
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters (e.g. malformed config or missing required fields)",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Error",
									},
									"example": map[string]interface{}{
										"error": "stdio mode requires the command and args parameters",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "delete the external MCP",
					"description": "delete the specified external MCP configuration",
					"operationId": "deleteExternalMCP",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "MCP name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "the MCP does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/external-mcp/{name}/start": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "start the external MCP",
					"description": "start the specified external MCP server",
					"operationId": "startExternalMCP",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "MCP name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "started successfully",
						},
						"404": map[string]interface{}{
							"description": "the MCP does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/external-mcp/{name}/stop": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"External MCP Management"},
					"summary":     "stop the external MCP",
					"description": "stop the specified external MCP server",
					"operationId": "stopExternalMCP",
					"parameters": []map[string]interface{}{
						{
							"name":        "name",
							"in":          "path",
							"required":    true,
							"description": "MCP name",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "stopped successfully",
						},
						"404": map[string]interface{}{
							"description": "the MCP does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/attack-chain/{conversationId}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"attack chain"},
					"summary":     "get the attack chain",
					"description": "get the attack chain visualization data of the specified conversation",
					"operationId": "getAttackChain",
					"parameters": []map[string]interface{}{
						{
							"name":        "conversationId",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/AttackChain",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "conversation does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/attack-chain/{conversationId}/regenerate": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"attack chain"},
					"summary":     "regenerate the attack chain",
					"description": "regenerate the attack chain visualization data for the specified conversation",
					"operationId": "regenerateAttackChain",
					"parameters": []map[string]interface{}{
						{
							"name":        "conversationId",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "regenerated successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/AttackChain",
									},
								},
							},
						},
						"404": map[string]interface{}{
							"description": "conversation does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/conversations/{id}/pinned": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"Conversation Management"},
					"summary":     "pin or unpin the conversation",
					"description": "set or clear the conversation's pinned state",
					"operationId": "updateConversationPinned",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"pinned"},
									"properties": map[string]interface{}{
										"pinned": map[string]interface{}{
											"type":        "boolean",
											"description": "whether pinned",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
						},
						"404": map[string]interface{}{
							"description": "conversation does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/categories": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "get categories",
					"description": "get all categories of the knowledge base",
					"operationId": "getKnowledgeCategories",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"categories": map[string]interface{}{
												"type":        "array",
												"description": "category list",
												"items": map[string]interface{}{
													"type": "string",
												},
											},
											"enabled": map[string]interface{}{
												"type":        "boolean",
												"description": "whether the knowledge base is enabled",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/items": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "list knowledge items",
					"description": "fetch knowledge item summaries in the knowledge base page by page (category and keyword filtering supported)",
					"operationId": "getKnowledgeItems",
					"parameters": []map[string]interface{}{
						{
							"name":        "category",
							"in":          "query",
							"required":    false,
							"description": "filter by category",
							"schema":      map[string]interface{}{"type": "string"},
						},
						{
							"name":        "search",
							"in":          "query",
							"required":    false,
							"description": "search by title, category, path, or content keyword",
							"schema":      map[string]interface{}{"type": "string"},
						},
						{
							"name":        "limit",
							"in":          "query",
							"required":    false,
							"description": "entries per page (1-500, default 50)",
							"schema":      map[string]interface{}{"type": "integer"},
						},
						{
							"name":        "offset",
							"in":          "query",
							"required":    false,
							"description": "page offset (default 0)",
							"schema":      map[string]interface{}{"type": "integer"},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"items": map[string]interface{}{
												"type":        "array",
												"description": "knowledge item list",
											},
											"total": map[string]interface{}{
												"type":        "integer",
												"description": "total number of matched knowledge items",
											},
											"limit": map[string]interface{}{
												"type":        "integer",
												"description": "entries per page",
											},
											"offset": map[string]interface{}{
												"type":        "integer",
												"description": "offset",
											},
											"enabled": map[string]interface{}{
												"type":        "boolean",
												"description": "whether the knowledge base is enabled",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "create a knowledge item",
					"description": "create a new knowledge item",
					"operationId": "createKnowledgeItem",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":        "object",
									"description": "knowledge item data",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/items/{id}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "get a knowledge item",
					"description": "get the details of the specified knowledge item",
					"operationId": "getKnowledgeItem",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "knowledge item ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
						},
						"404": map[string]interface{}{
							"description": "knowledge item does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "update a knowledge item",
					"description": "update the specified knowledge item",
					"operationId": "updateKnowledgeItem",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "knowledge item ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":        "object",
									"description": "knowledge item data",
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
						},
						"404": map[string]interface{}{
							"description": "knowledge item does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "delete a knowledge item",
					"description": "delete the specified knowledge item",
					"operationId": "deleteKnowledgeItem",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "knowledge item ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "knowledge item does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/index-status": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "get the index status",
					"description": "get the build status of the knowledge base index",
					"operationId": "getIndexStatus",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"enabled": map[string]interface{}{
												"type":        "boolean",
												"description": "whether the knowledge base is enabled",
											},
											"total_items": map[string]interface{}{
												"type":        "integer",
												"description": "total knowledge item count",
											},
											"indexed_items": map[string]interface{}{
												"type":        "integer",
												"description": "indexed knowledge item count",
											},
											"progress_percent": map[string]interface{}{
												"type":        "number",
												"description": "index progress percentage",
											},
											"is_complete": map[string]interface{}{
												"type":        "boolean",
												"description": "whether indexing is complete",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/index": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "build the index",
					"description": "build the knowledge base vector index. By default only items without vectors are processed; mode=full rebuilds everything.",
					"operationId": "startKnowledgeIndex",
					"parameters": []map[string]interface{}{
						{
							"name":        "mode",
							"in":          "query",
							"required":    false,
							"description": "index mode: missing (default, backfill missing vectors) or full (full rebuild)",
							"schema": map[string]interface{}{
								"type":    "string",
								"enum":    []string{"missing", "full"},
								"default": "missing",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "the index task has been started",
						},
						"400": map[string]interface{}{
							"description": "invalid mode parameter",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
						"409": map[string]interface{}{
							"description": "an index task is already running",
						},
					},
				},
			},
			"/api/knowledge/scan": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "scan the knowledge base",
					"description": "scan the knowledge base directory and import new knowledge files",
					"operationId": "scanKnowledgeBase",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "the scan task has been started",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/search": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "search the knowledge base",
					"description": "Search the knowledge base for related content. Vector retrieval ranks results by semantic (cosine) similarity between the query and knowledge chunks.\n**Search notes**:\n- semantic similarity search: embeddings + cosine similarity, with a configurable similarity threshold and TopK\n- can filter by metadata such as risk type (e.g. SQL injection, XSS, file upload)\n- call /api/knowledge/categories first to get the available risk type list\n**Usage example**:\n```json\n{\n  \"query\": \"SQL injection detection techniques\",\n  \"riskType\": \"SQL injection\",\n  \"topK\": 10,\n  \"threshold\": 0.7\n}\n```",
					"operationId": "searchKnowledge",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"query"},
									"properties": map[string]interface{}{
										"query": map[string]interface{}{
											"type":        "string",
											"description": "the search query describing the security knowledge topic you want to learn about (required)",
											"example":     "techniques for detecting SQL injection vulnerabilities",
										},
										"riskType": map[string]interface{}{
											"type":        "string",
											"description": "optional: the risk type (e.g. SQL injection, XSS, file upload). Call /api/knowledge/categories first to get the available risk type list, then search with the correct type to precisely cut retrieval time. All types are searched when omitted.",
											"example":     "SQL injection",
										},
										"topK": map[string]interface{}{
											"type":        "integer",
											"description": "optional: number of top-K results to return; default 5",
											"default":     5,
											"minimum":     1,
											"maximum":     50,
											"example":     5,
										},
										"threshold": map[string]interface{}{
											"type":        "number",
											"format":      "float",
											"description": "optional: similarity threshold (0-1); default 0.7. Only results with similarity >= this value are returned",
											"default":     0.7,
											"minimum":     0,
											"maximum":     1,
											"example":     0.7,
										},
									},
								},
								"examples": map[string]interface{}{
									"basic": map[string]interface{}{
										"summary":     "basic search",
										"description": "the simplest search; only the query is provided",
										"value": map[string]interface{}{
											"query": "techniques for detecting SQL injection vulnerabilities",
										},
									},
									"withRiskType": map[string]interface{}{
										"summary":     "search by risk type",
										"description": "precise search with a specified risk type",
										"value": map[string]interface{}{
											"query":     "techniques for detecting SQL injection vulnerabilities",
											"riskType":  "SQL injection",
											"topK":      5,
											"threshold": 0.7,
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "search succeeded",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"results": map[string]interface{}{
												"type":        "array",
												"description": "the search result list; each result contains item (knowledge item info), chunks (matched knowledge chunks), and score (similarity score)",
												"items": map[string]interface{}{
													"type": "object",
													"properties": map[string]interface{}{
														"item": map[string]interface{}{
															"type":        "object",
															"description": "knowledge item information",
														},
														"chunks": map[string]interface{}{
															"type":        "array",
															"description": "matched knowledge chunk list",
														},
														"score": map[string]interface{}{
															"type":        "number",
															"description": "similarity score (0 to 1)",
														},
													},
												},
											},
											"enabled": map[string]interface{}{
												"type":        "boolean",
												"description": "whether the knowledge base is enabled",
											},
										},
									},
									"example": map[string]interface{}{
										"results": []map[string]interface{}{
											{
												"item": map[string]interface{}{
													"id":       "item-1",
													"title":    "SQL injection vulnerability detection",
													"category": "SQL injection",
												},
												"chunks": []map[string]interface{}{
													{
														"text": "Techniques for detecting SQL injection vulnerabilities include...",
													},
												},
												"score": 0.85,
											},
										},
										"enabled": true,
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "invalid request parameters (e.g. empty query)",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/Error",
									},
									"example": map[string]interface{}{
										"error": "query cannot be empty",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
						"500": map[string]interface{}{
							"description": "internal server error (e.g. the knowledge base is disabled or retrieval failed)",
						},
					},
				},
			},
			"/api/knowledge/retrieval-logs": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "get retrieval logs",
					"description": "get the knowledge base retrieval logs",
					"operationId": "getRetrievalLogs",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"logs": map[string]interface{}{
												"type":        "array",
												"description": "retrieval log list",
											},
											"enabled": map[string]interface{}{
												"type":        "boolean",
												"description": "whether the knowledge base is enabled",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/knowledge/retrieval-logs/{id}": map[string]interface{}{
				"delete": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "delete retrieval logs",
					"description": "delete the specified retrieval log",
					"operationId": "deleteRetrievalLog",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "log ID",
							"schema": map[string]interface{}{
								"type": "string",
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
						},
						"404": map[string]interface{}{
							"description": "the log does not exist",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			// ==================== 对话交互 - 缺失端点 ====================
			"/api/conversations/{id}/delete-turn": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Conversation Interaction"},
					"summary":     "delete a conversation turn",
					"description": "delete the conversation turn containing the specified message (from that turn's user message until just before the next user message) and clear the last_react state.",
					"operationId": "deleteConversationTurn",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "conversation ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"messageId"},
									"properties": map[string]interface{}{
										"messageId": map[string]interface{}{
											"type":        "string",
											"description": "anchor message ID marking the turn to delete",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"deletedMessageIds": map[string]interface{}{
												"type":        "array",
												"items":       map[string]interface{}{"type": "string"},
												"description": "list of deleted message IDs",
											},
											"message": map[string]interface{}{
												"type":    "string",
												"example": "ok",
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters or deletion failed"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "conversation does not exist"},
					},
				},
			},
			"/api/messages/{id}/process-details": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Conversation Interaction"},
					"summary":     "get message process details",
					"description": "load the execution process details of the specified message on demand with pagination, including tool calls, thinking steps, and other events.",
					"operationId": "getMessageProcessDetails",
					"parameters": []map[string]interface{}{
						{
							"name":        "id",
							"in":          "path",
							"required":    true,
							"description": "message ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
						{
							"name":        "summary",
							"in":          "query",
							"required":    false,
							"description": "return only the process details summary (total / iterationCount / maxIteration)",
							"schema":      map[string]interface{}{"type": "boolean"},
						},
						{
							"name":        "limit",
							"in":          "query",
							"required":    false,
							"description": "page size; default 50, max 500",
							"schema":      map[string]interface{}{"type": "integer", "default": 50, "maximum": 500},
						},
						{
							"name":        "offset",
							"in":          "query",
							"required":    false,
							"description": "page offset; default 0",
							"schema":      map[string]interface{}{"type": "integer", "default": 0},
						},
						{
							"name":        "full",
							"in":          "query",
							"required":    false,
							"description": "explicitly return the full process details; recommended only for exports or legacy integrations",
							"schema":      map[string]interface{}{"type": "boolean"},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"processDetails": map[string]interface{}{
												"type": "array",
												"items": map[string]interface{}{
													"type": "object",
													"properties": map[string]interface{}{
														"id":             map[string]interface{}{"type": "string", "description": "details record ID"},
														"messageId":      map[string]interface{}{"type": "string", "description": "the owning message ID"},
														"conversationId": map[string]interface{}{"type": "string", "description": "the owning conversation ID"},
														"eventType":      map[string]interface{}{"type": "string", "description": "event type (e.g. tool_call, thinking)"},
														"message":        map[string]interface{}{"type": "string", "description": "event message"},
														"data":           map[string]interface{}{"description": "event extra data (JSON object)"},
														"createdAt":      map[string]interface{}{"type": "string", "format": "date-time", "description": "created at"},
													},
												},
											},
											"total":   map[string]interface{}{"type": "integer", "description": "total process details"},
											"offset":  map[string]interface{}{"type": "integer", "description": "current page offset"},
											"limit":   map[string]interface{}{"type": "integer", "description": "current page size"},
											"hasMore": map[string]interface{}{"type": "boolean", "description": "whether more process details exist"},
											"summary": map[string]interface{}{
												"type":        "object",
												"description": "the summary returned when summary=1",
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 批量任务 - 缺失端点 ====================
			"/api/batch-tasks/{queueId}/rerun": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Batch Tasks"},
					"summary":     "re-run the batch task queue",
					"description": "reset a completed or cancelled batch task queue and start executing all tasks again.",
					"operationId": "rerunBatchQueue",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "re-run succeeded",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{"type": "string", "example": "the batch tasks have been restarted"},
											"queueId": map[string]interface{}{"type": "string", "description": "queue ID"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "only completed or cancelled queues can be re-run"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "queue does not exist"},
					},
				},
			},
			"/api/batch-tasks/{queueId}/metadata": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"Batch Tasks"},
					"summary":     "update queue metadata",
					"description": "update the title, role, and agent mode of a batch task queue.",
					"operationId": "updateBatchQueueMetadata",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"title":     map[string]interface{}{"type": "string", "description": "queue title"},
										"role":      map[string]interface{}{"type": "string", "description": "the role name in use"},
										"agentMode": map[string]interface{}{"type": "string", "description": "agent mode", "enum": []string{"single", "deep", "plan_execute", "supervisor"}},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"queue": map[string]interface{}{"$ref": "#/components/schemas/BatchQueue"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/batch-tasks/{queueId}/schedule": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"Batch Tasks"},
					"summary":     "update the queue schedule configuration",
					"description": "update the schedule mode and cron expression of a batch task queue. The queue cannot be modified while it is running.",
					"operationId": "updateBatchQueueSchedule",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"scheduleMode": map[string]interface{}{"type": "string", "description": "schedule mode", "enum": []string{"manual", "cron"}},
										"cronExpr":     map[string]interface{}{"type": "string", "description": "cron expression (required when scheduleMode is cron)", "example": "0 2 * * *"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"queue": map[string]interface{}{"$ref": "#/components/schemas/BatchQueue"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters or the queue is running"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "queue does not exist"},
					},
				},
			},
			"/api/batch-tasks/{queueId}/schedule-enabled": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"Batch Tasks"},
					"summary":     "toggle cron automatic scheduling",
					"description": "enable or disable automatic cron scheduling for the batch task queue; manual execution is unaffected.",
					"operationId": "setBatchQueueScheduleEnabled",
					"parameters": []map[string]interface{}{
						{
							"name":        "queueId",
							"in":          "path",
							"required":    true,
							"description": "queue ID",
							"schema":      map[string]interface{}{"type": "string"},
						},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"scheduleEnabled"},
									"properties": map[string]interface{}{
										"scheduleEnabled": map[string]interface{}{"type": "boolean", "description": "whether to enable automatic scheduling"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "setting saved",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"queue": map[string]interface{}{"$ref": "#/components/schemas/BatchQueue"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "queue does not exist"},
					},
				},
			},
			// ==================== FOFA信息收集 ====================
			"/api/fofa/search": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"FOFA Asset Discovery"},
					"summary":     "FOFA search",
					"description": "execute the FOFA search query through the backend proxy and return asset information.",
					"operationId": "fofaSearch",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"query"},
									"properties": map[string]interface{}{
										"query":  map[string]interface{}{"type": "string", "description": "FOFA query syntax", "example": "domain=\"example.com\""},
										"size":   map[string]interface{}{"type": "integer", "description": "number of results to return (default 100, max 10000)", "default": 100},
										"page":   map[string]interface{}{"type": "integer", "description": "page number (default 1)", "default": 1},
										"fields": map[string]interface{}{"type": "string", "description": "returned fields, comma separated", "example": "host,ip,port,title"},
										"full":   map[string]interface{}{"type": "boolean", "description": "whether to query all data", "default": false},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "search succeeded",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"query":         map[string]interface{}{"type": "string", "description": "the query actually executed"},
											"size":          map[string]interface{}{"type": "integer"},
											"page":          map[string]interface{}{"type": "integer"},
											"total":         map[string]interface{}{"type": "integer", "description": "total match count"},
											"fields":        map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
											"results_count": map[string]interface{}{"type": "integer"},
											"results":       map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "object"}, "description": "search result list"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/fofa/parse": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"FOFA Asset Discovery"},
					"summary":     "parse natural language into FOFA syntax",
					"description": "use AI to parse a natural-language description into FOFA query syntax; confirm manually before running the query.",
					"operationId": "fofaParse",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"text"},
									"properties": map[string]interface{}{
										"text": map[string]interface{}{"type": "string", "description": "natural language description", "example": "find websites running WordPress"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "resolution succeeded",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"query":       map[string]interface{}{"type": "string", "description": "the generated FOFA query syntax"},
											"explanation": map[string]interface{}{"type": "string", "description": "syntax explanation"},
											"warnings":    map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "potential risks or ambiguity notes"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 配置管理 - 缺失端点 ====================
			"/api/config/test-vision": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "test the vision model connection and image recognition",
					"description": "send a synthetic captcha test image to verify the vision model is available and can recognize images. Any configured AI channel can be reused via vision.channel_id.",
					"operationId": "testVision",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"vision"},
									"properties": map[string]interface{}{
										"channel_id": map[string]interface{}{"type": "string", "description": "the fallback AI channel ID (optional)"},
										"vision":     map[string]interface{}{"$ref": "#/components/schemas/VisionConfig"},
										"openai": map[string]interface{}{
											"type":        "object",
											"description": "optional fallback LLM configuration (used when vision does not explicitly override it)",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "test result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"success":    map[string]interface{}{"type": "boolean"},
											"error":      map[string]interface{}{"type": "string"},
											"model":      map[string]interface{}{"type": "string"},
											"latency_ms": map[string]interface{}{"type": "number"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/config/test-embedding": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "test the knowledge base embedding model connection",
					"description": "test whether the knowledge base embedding model API is available; returns the vector dimension and latency.",
					"operationId": "testEmbedding",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"embedding"},
									"properties": map[string]interface{}{
										"channel_id": map[string]interface{}{"type": "string"},
										"embedding":  map[string]interface{}{"type": "object"},
										"openai":     map[string]interface{}{"type": "object"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "test result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"success":    map[string]interface{}{"type": "boolean"},
											"error":      map[string]interface{}{"type": "string"},
											"model":      map[string]interface{}{"type": "string"},
											"dimensions": map[string]interface{}{"type": "integer"},
											"latency_ms": map[string]interface{}{"type": "number"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/config/test-openai": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "test the OpenAI API connection",
					"description": "test the specified OpenAI/Claude API configuration. When test_image is enabled, a synthetic image is sent through Pi and the recognition result is verified.",
					"operationId": "testOpenAI",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"api_key", "model"},
									"properties": map[string]interface{}{
										"provider":   map[string]interface{}{"type": "string", "description": "LLM provider (openai/claude)", "example": "openai"},
										"base_url":   map[string]interface{}{"type": "string", "description": "API base URL (optional; auto-selected based on provider by default)"},
										"api_key":    map[string]interface{}{"type": "string", "description": "API key"},
										"model":      map[string]interface{}{"type": "string", "description": "model name", "example": "gpt-4"},
										"test_image": map[string]interface{}{"type": "boolean", "description": "verify whether the model can read a synthetic image"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "test result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"success":    map[string]interface{}{"type": "boolean", "description": "whether the connection succeeded"},
											"error":      map[string]interface{}{"type": "string", "description": "failure reason (when success=false)"},
											"model":      map[string]interface{}{"type": "string", "description": "the model actually used (when success=true)"},
											"latency_ms": map[string]interface{}{"type": "number", "description": "latency in milliseconds"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/config/test-audit-model": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "test the configured audit model",
					"description": "choose the chat model or the TypeSafe Jev protocol via hitl.audit_backend. Omitted fields use the saved audit configuration; empty address and model inherit the main model or the Jev defaults per audit rules. Empty or masked keys reuse the saved audit key, and only chat backends can inherit the main model key. The test does not save configuration.",
					"operationId": "testAuditModel",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"audit_backend": map[string]interface{}{"type": "string", "description": "the audit backend for this test (openai or typesafe); the saved value is used when omitted"},
										"provider":      map[string]interface{}{"type": "string", "description": "the chat protocol provider for this test (empty string inherits the main model, or openai_compatible / claude)"},
										"base_url":      map[string]interface{}{"type": "string", "description": "the API base URL for this test; must contain http:// or https://"},
										"api_key":       map[string]interface{}{"type": "string", "description": "the API key for this test; empty or ******** reuses the saved key"},
										"model":         map[string]interface{}{"type": "string", "description": "the model for this test"},
										"clear_api_key": map[string]interface{}{"type": "boolean", "description": "when true, test with the independent audit key cleared (inherits the main model key)"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "test result: success, model, latency_ms"},
						"400": map[string]interface{}{"description": "invalid parameters or the model is not configured"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"403": map[string]interface{}{"description": "requires the config:write permission"},
					},
				},
			},
			"/api/config/test-typesafe": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "test the TypeSafe Jev connection",
					"description": "send a minimal Noul request to verify the TypeSafe System One API key works.",
					"operationId": "testTypeSafe",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"api_key"},
									"properties": map[string]interface{}{
										"base_url": map[string]interface{}{"type": "string", "description": "optional; default https://api.typesafe.ai"},
										"api_key":  map[string]interface{}{"type": "string", "description": "TypeSafe API Key"},
										"model":    map[string]interface{}{"type": "string", "description": "optional; default jev-latest", "example": "jev-latest"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "test result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"success":    map[string]interface{}{"type": "boolean"},
											"error":      map[string]interface{}{"type": "string"},
											"model":      map[string]interface{}{"type": "string"},
											"latency_ms": map[string]interface{}{"type": "number"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/config/list-models": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Configuration Management"},
					"summary":     "get the model list",
					"description": "proxy the OpenAI-compatible GET /models call and return the available model id list. Claude is not supported.",
					"operationId": "listModels",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"api_key"},
									"properties": map[string]interface{}{
										"provider":        map[string]interface{}{"type": "string", "description": "LLM provider (openai/claude)", "example": "openai"},
										"context_profile": map[string]interface{}{"type": "string", "description": "context configuration used to preview the model default window"},
										"base_url":        map[string]interface{}{"type": "string", "description": "API base URL (optional)"},
										"api_key":         map[string]interface{}{"type": "string", "description": "API key"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetch result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"success":   map[string]interface{}{"type": "boolean"},
											"supported": map[string]interface{}{"type": "boolean"},
											"error":     map[string]interface{}{"type": "string"},
											"models":    map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
											"model_defaults": map[string]interface{}{"type": "object", "additionalProperties": map[string]interface{}{
												"type": "object", "properties": map[string]interface{}{
													"context_window": map[string]interface{}{"type": "integer"},
													"image_input":    map[string]interface{}{"type": "boolean"},
												},
											}},
											"count": map[string]interface{}{"type": "integer"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 终端 ====================
			"/api/terminal/run": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Terminal"},
					"summary":     "execute a terminal command",
					"description": "execute a shell command on the server and return the result.",
					"operationId": "terminalRun",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"command"},
									"properties": map[string]interface{}{
										"command": map[string]interface{}{"type": "string", "description": "the command to execute"},
										"shell":   map[string]interface{}{"type": "string", "description": "shell type (default sh/cmd)"},
										"cwd":     map[string]interface{}{"type": "string", "description": "working directory (optional)"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "execution finished",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"stdout":    map[string]interface{}{"type": "string", "description": "stdout"},
											"stderr":    map[string]interface{}{"type": "string", "description": "stderr"},
											"exit_code": map[string]interface{}{"type": "integer", "description": "exit code"},
											"error":     map[string]interface{}{"type": "string", "description": "execution error (optional)"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/terminal/run/stream": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Terminal"},
					"summary":     "execute a terminal command in streaming mode",
					"description": "Stream the shell command over SSE and return output in real time. Each event carries JSON: {\"t\": \"out\"|\"err\"|\"exit\", \"d\": \"data\", \"c\": exit code}",
					"operationId": "terminalRunStream",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"command"},
									"properties": map[string]interface{}{
										"command": map[string]interface{}{"type": "string", "description": "the command to execute"},
										"shell":   map[string]interface{}{"type": "string", "description": "shell type (default sh/cmd)"},
										"cwd":     map[string]interface{}{"type": "string", "description": "working directory (optional)"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "SSE event stream",
							"content": map[string]interface{}{
								"text/event-stream": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":        "string",
										"description": "Server-Sent Events stream; each event is JSON: {\\\"t\\\":\\\"out|err|exit\\\",\\\"d\\\":\\\"data\\\",\\\"c\\\":exitCode}",
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/terminal/ws": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Terminal"},
					"summary":     "WebSocket terminal",
					"description": "Open an interactive terminal connection over WebSocket with PTY support. The client sends text/binary data as input, or a JSON message to resize the terminal: {\"type\":\"resize\",\"cols\":80,\"rows\":24}. The server returns binary PTY output.",
					"operationId": "terminalWS",
					"responses": map[string]interface{}{
						"101": map[string]interface{}{"description": "WebSocket connection established"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== WebShell管理 ====================
			"/api/webshell/connections": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "list web shell connections",
					"description": "get the list of all saved web shell connection configurations.",
					"operationId": "listWebshellConnections",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "array",
										"items": map[string]interface{}{
											"type": "object",
											"properties": map[string]interface{}{
												"id":         map[string]interface{}{"type": "string", "description": "connection ID"},
												"url":        map[string]interface{}{"type": "string", "description": "WebShell URL"},
												"password":   map[string]interface{}{"type": "string", "description": "connection password"},
												"type":       map[string]interface{}{"type": "string", "description": "shell type", "enum": []string{"php", "asp", "aspx", "jsp", "custom"}},
												"method":     map[string]interface{}{"type": "string", "description": "request method", "enum": []string{"get", "post"}},
												"cmd_param":  map[string]interface{}{"type": "string", "description": "command parameter name"},
												"remark":     map[string]interface{}{"type": "string", "description": "notes"},
												"created_at": map[string]interface{}{"type": "string", "format": "date-time"},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "create a web shell connection",
					"description": "save a new web shell connection configuration.",
					"operationId": "createWebshellConnection",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"url"},
									"properties": map[string]interface{}{
										"url":       map[string]interface{}{"type": "string", "description": "WebShell URL"},
										"password":  map[string]interface{}{"type": "string", "description": "connection password"},
										"type":      map[string]interface{}{"type": "string", "description": "shell type", "enum": []string{"php", "asp", "aspx", "jsp", "custom"}},
										"method":    map[string]interface{}{"type": "string", "description": "request method", "enum": []string{"get", "post"}},
										"cmd_param": map[string]interface{}{"type": "string", "description": "command parameter name"},
										"remark":    map[string]interface{}{"type": "string", "description": "notes"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "created successfully"},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/webshell/connections/{id}": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "update the web shell connection",
					"description": "update an existing web shell connection configuration.",
					"operationId": "updateWebshellConnection",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "description": "connection ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"url":       map[string]interface{}{"type": "string"},
										"password":  map[string]interface{}{"type": "string"},
										"type":      map[string]interface{}{"type": "string", "enum": []string{"php", "asp", "aspx", "jsp", "custom"}},
										"method":    map[string]interface{}{"type": "string", "enum": []string{"get", "post"}},
										"cmd_param": map[string]interface{}{"type": "string"},
										"remark":    map[string]interface{}{"type": "string"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "updated successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the connection does not exist"},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "delete the web shell connection",
					"description": "delete the specified web shell connection configuration.",
					"operationId": "deleteWebshellConnection",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "description": "connection ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "deleted successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the connection does not exist"},
					},
				},
			},
			"/api/webshell/connections/{id}/state": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "get connection state",
					"description": "get the saved state data of the web shell connection.",
					"operationId": "getWebshellConnectionState",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "description": "connection ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"state": map[string]interface{}{"type": "object", "description": "state data (arbitrary JSON)"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "save connection state",
					"description": "save the web shell connection's state data.",
					"operationId": "saveWebshellConnectionState",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "description": "connection ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"state": map[string]interface{}{"type": "object", "description": "state data (arbitrary JSON)"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "saved successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/webshell/connections/{id}/ai-history": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "get AI conversation history",
					"description": "get the AI-assisted conversation history of the specified web shell connection.",
					"operationId": "getWebshellAIHistory",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "description": "connection ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"conversationId": map[string]interface{}{"type": "string"},
											"messages": map[string]interface{}{
												"type": "array",
												"items": map[string]interface{}{
													"type": "object",
													"properties": map[string]interface{}{
														"id":        map[string]interface{}{"type": "string"},
														"role":      map[string]interface{}{"type": "string"},
														"content":   map[string]interface{}{"type": "string"},
														"createdAt": map[string]interface{}{"type": "string", "format": "date-time"},
													},
												},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/webshell/connections/{id}/ai-conversations": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "list AI conversations",
					"description": "get all AI-assisted conversations of the specified web shell connection.",
					"operationId": "listWebshellAIConversations",
					"parameters": []map[string]interface{}{
						{"name": "id", "in": "path", "required": true, "description": "connection ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "array",
										"items": map[string]interface{}{
											"type": "object",
											"properties": map[string]interface{}{
												"id":        map[string]interface{}{"type": "string"},
												"title":     map[string]interface{}{"type": "string"},
												"createdAt": map[string]interface{}{"type": "string", "format": "date-time"},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/webshell/exec": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "execute a web shell command",
					"description": "execute a remote command through the specified web shell connection.",
					"operationId": "webshellExec",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"url", "command"},
									"properties": map[string]interface{}{
										"url":       map[string]interface{}{"type": "string", "description": "WebShell URL"},
										"password":  map[string]interface{}{"type": "string"},
										"type":      map[string]interface{}{"type": "string", "enum": []string{"php", "asp", "aspx", "jsp", "custom"}},
										"method":    map[string]interface{}{"type": "string", "enum": []string{"get", "post"}},
										"cmd_param": map[string]interface{}{"type": "string"},
										"command":   map[string]interface{}{"type": "string", "description": "the command to execute"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "execution result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"ok":        map[string]interface{}{"type": "boolean"},
											"output":    map[string]interface{}{"type": "string", "description": "command output"},
											"error":     map[string]interface{}{"type": "string", "description": "error message"},
											"http_code": map[string]interface{}{"type": "integer", "description": "HTTP response code"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/webshell/file": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Web Shell Management"},
					"summary":     "web shell file operations",
					"description": "perform remote file operations through the web shell (list directory, read/write files, create directory, rename, delete, upload, etc.).",
					"operationId": "webshellFileOp",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"url", "action", "path"},
									"properties": map[string]interface{}{
										"url":         map[string]interface{}{"type": "string", "description": "WebShell URL"},
										"password":    map[string]interface{}{"type": "string"},
										"type":        map[string]interface{}{"type": "string", "enum": []string{"php", "asp", "aspx", "jsp", "custom"}},
										"method":      map[string]interface{}{"type": "string", "enum": []string{"get", "post"}},
										"cmd_param":   map[string]interface{}{"type": "string"},
										"action":      map[string]interface{}{"type": "string", "description": "operation type", "enum": []string{"list", "read", "delete", "write", "mkdir", "rename", "upload", "upload_chunk"}},
										"path":        map[string]interface{}{"type": "string", "description": "target file/directory path"},
										"target_path": map[string]interface{}{"type": "string", "description": "target path (used by rename)"},
										"content":     map[string]interface{}{"type": "string", "description": "file content (used by write/upload)"},
										"chunk_index": map[string]interface{}{"type": "integer", "description": "chunk index (used by upload_chunk)"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "operation result",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"ok":     map[string]interface{}{"type": "boolean"},
											"output": map[string]interface{}{"type": "string"},
											"error":  map[string]interface{}{"type": "string"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 对话附件 ====================
			"/api/chat-uploads": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "list attachments",
					"description": "get the conversation file list, including manually uploaded attachments, tool outputs, and session artifacts; supports filtering by conversation, project, source, and file name.",
					"operationId": "listChatUploads",
					"parameters": []map[string]interface{}{
						{"name": "conversation", "in": "query", "required": false, "description": "filter by conversation ID", "schema": map[string]interface{}{"type": "string"}},
						{"name": "project", "in": "query", "required": false, "description": "filter by project ID", "schema": map[string]interface{}{"type": "string"}},
						{"name": "source", "in": "query", "required": false, "description": "filter by source: upload/reduction/workspace/conversation_artifact/all", "schema": map[string]interface{}{"type": "string", "enum": []string{"all", "upload", "reduction", "workspace", "conversation_artifact"}}},
						{"name": "search", "in": "query", "required": false, "description": "search by file name or sub-path", "schema": map[string]interface{}{"type": "string"}},
						{"name": "page", "in": "query", "required": false, "description": "page number, starting from 1", "schema": map[string]interface{}{"type": "integer", "default": 1}},
						{"name": "pageSize", "in": "query", "required": false, "description": "page size; pass all to return everything", "schema": map[string]interface{}{"oneOf": []map[string]interface{}{{"type": "integer"}, {"type": "string", "enum": []string{"all"}}}}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"files": map[string]interface{}{
												"type": "array",
												"items": map[string]interface{}{
													"type": "object",
													"properties": map[string]interface{}{
														"relativePath":      map[string]interface{}{"type": "string"},
														"absolutePath":      map[string]interface{}{"type": "string"},
														"name":              map[string]interface{}{"type": "string"},
														"size":              map[string]interface{}{"type": "integer"},
														"modifiedUnix":      map[string]interface{}{"type": "integer"},
														"date":              map[string]interface{}{"type": "string"},
														"conversationId":    map[string]interface{}{"type": "string"},
														"conversationTitle": map[string]interface{}{"type": "string"},
														"projectId":         map[string]interface{}{"type": "string"},
														"projectName":       map[string]interface{}{"type": "string"},
														"subPath":           map[string]interface{}{"type": "string"},
														"source":            map[string]interface{}{"type": "string", "description": "upload/reduction/workspace/conversation_artifact"},
													},
												},
											},
											"folders": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
											"total":   map[string]interface{}{"type": "integer"},
											"page":    map[string]interface{}{"type": "integer"},
											"pageSize": map[string]interface{}{
												"type": "integer",
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "upload an attachment",
					"description": "upload a file into the conversation attachment directory (multipart/form-data).",
					"operationId": "uploadChatFile",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"multipart/form-data": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"file"},
									"properties": map[string]interface{}{
										"file":           map[string]interface{}{"type": "string", "format": "binary", "description": "the uploaded file"},
										"conversationId": map[string]interface{}{"type": "string", "description": "the associated conversation ID (optional)"},
										"relativeDir":    map[string]interface{}{"type": "string", "description": "target directory relative path (optional)"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "uploaded successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"ok":           map[string]interface{}{"type": "boolean"},
											"relativePath": map[string]interface{}{"type": "string"},
											"absolutePath": map[string]interface{}{"type": "string"},
											"name":         map[string]interface{}{"type": "string"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "delete an attachment",
					"description": "delete the specified conversation attachment file.",
					"operationId": "deleteChatUpload",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"path"},
									"properties": map[string]interface{}{
										"path": map[string]interface{}{"type": "string", "description": "file relative path"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "deleted successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/chat-uploads/export": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "export attachments",
					"description": "export conversation files as a ZIP archive with manifest.json under the current filters.",
					"operationId": "exportChatUploads",
					"parameters": []map[string]interface{}{
						{"name": "conversation", "in": "query", "required": false, "description": "filter by conversation ID", "schema": map[string]interface{}{"type": "string"}},
						{"name": "project", "in": "query", "required": false, "description": "filter by project ID", "schema": map[string]interface{}{"type": "string"}},
						{"name": "source", "in": "query", "required": false, "description": "filter by source: upload/reduction/workspace/conversation_artifact/all", "schema": map[string]interface{}{"type": "string", "enum": []string{"all", "upload", "reduction", "workspace", "conversation_artifact"}}},
						{"name": "search", "in": "query", "required": false, "description": "search by file name or sub-path", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "ZIP file download",
							"content": map[string]interface{}{
								"application/zip": map[string]interface{}{
									"schema": map[string]interface{}{"type": "string", "format": "binary"},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/chat-uploads/download": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "download an attachment",
					"description": "download the specified conversation attachment file.",
					"operationId": "downloadChatUpload",
					"parameters": []map[string]interface{}{
						{"name": "path", "in": "query", "required": true, "description": "file relative path", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "file download",
							"content": map[string]interface{}{
								"application/octet-stream": map[string]interface{}{
									"schema": map[string]interface{}{"type": "string", "format": "binary"},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the file does not exist"},
					},
				},
			},
			"/api/chat-uploads/path": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "resolve an attachment path",
					"description": "resolve a relative path or internal virtual path from file management into a server absolute path, for copying file/directory paths.",
					"operationId": "resolveChatUploadPath",
					"parameters": []map[string]interface{}{
						{"name": "path", "in": "query", "required": true, "description": "relative path or virtual path (e.g. __workspace__/projects/<id>/csv)", "schema": map[string]interface{}{"type": "string"}},
						{"name": "kind", "in": "query", "required": false, "description": "path type: file/directory, default file", "schema": map[string]interface{}{"type": "string", "enum": []string{"file", "directory"}}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "resolution succeeded",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"absolutePath": map[string]interface{}{"type": "string"},
											"isDir":        map[string]interface{}{"type": "boolean"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"403": map[string]interface{}{"description": "no permission to access"},
						"404": map[string]interface{}{"description": "the path does not exist"},
					},
				},
			},
			"/api/chat-uploads/content": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "get the attachment text content",
					"description": "read and return the content of a text file.",
					"operationId": "getChatUploadContent",
					"parameters": []map[string]interface{}{
						{"name": "path", "in": "query", "required": true, "description": "file relative path", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"content": map[string]interface{}{"type": "string", "description": "file text content"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the file does not exist"},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "write the attachment text content",
					"description": "write or overwrite the content of a text file.",
					"operationId": "putChatUploadContent",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"path", "content"},
									"properties": map[string]interface{}{
										"path":    map[string]interface{}{"type": "string", "description": "file relative path"},
										"content": map[string]interface{}{"type": "string", "description": "file text content"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "written successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/chat-uploads/mkdir": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "create attachment directory",
					"description": "create a subdirectory under the conversation attachment directory.",
					"operationId": "mkdirChatUpload",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"name"},
									"properties": map[string]interface{}{
										"parent": map[string]interface{}{"type": "string", "description": "parent directory relative path"},
										"name":   map[string]interface{}{"type": "string", "description": "directory name"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"ok":           map[string]interface{}{"type": "boolean"},
											"relativePath": map[string]interface{}{"type": "string"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/chat-uploads/rename": map[string]interface{}{
				"put": map[string]interface{}{
					"tags":        []string{"conversation attachments"},
					"summary":     "rename an attachment",
					"description": "rename a conversation attachment file or directory.",
					"operationId": "renameChatUpload",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"path", "newName"},
									"properties": map[string]interface{}{
										"path":    map[string]interface{}{"type": "string", "description": "current file relative path"},
										"newName": map[string]interface{}{"type": "string", "description": "new name"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "renamed successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"ok":           map[string]interface{}{"type": "boolean"},
											"relativePath": map[string]interface{}{"type": "string"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 机器人集成 ====================
			"/api/robot/wecom": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Bot Integration"},
					"summary":     "WeCom callback verification",
					"description": "WeCom server URL verification callback (used when configuring the message receiving address). No authentication required.",
					"operationId": "wecomCallbackVerify",
					"security":    []map[string]interface{}{},
					"parameters": []map[string]interface{}{
						{"name": "msg_signature", "in": "query", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "timestamp", "in": "query", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "nonce", "in": "query", "required": true, "schema": map[string]interface{}{"type": "string"}},
						{"name": "echostr", "in": "query", "required": true, "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "verification succeeded; returns the decrypted echostr"},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Bot Integration"},
					"summary":     "WeCom message callback",
					"description": "receive WeCom message events. No authentication required; called by the WeCom server.",
					"operationId": "wecomCallbackMessage",
					"security":    []map[string]interface{}{},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "processed successfully"},
					},
				},
			},
			"/api/robot/dingtalk": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Bot Integration"},
					"summary":     "DingTalk message callback",
					"description": "receive DingTalk message events. No authentication required; called by the DingTalk server.",
					"operationId": "dingtalkCallback",
					"security":    []map[string]interface{}{},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "processed successfully"},
					},
				},
			},
			"/api/robot/lark": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Bot Integration"},
					"summary":     "Feishu message callback",
					"description": "receive Feishu message events. No authentication required; called by the Feishu server.",
					"operationId": "larkCallback",
					"security":    []map[string]interface{}{},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "processed successfully"},
					},
				},
			},
			"/api/robot/test": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Bot Integration"},
					"summary":     "test bot message handling",
					"description": "simulate the bot message handling flow for debugging and verification. Login authentication required.",
					"operationId": "testRobot",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"platform", "text"},
									"properties": map[string]interface{}{
										"platform": map[string]interface{}{"type": "string", "description": "platform type", "enum": []string{"dingtalk", "lark", "wecom"}},
										"user_id":  map[string]interface{}{"type": "string", "description": "simulated user ID", "example": "test"},
										"text":     map[string]interface{}{"type": "string", "description": "message text", "example": "help"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{"description": "processed successfully"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 多代理Markdown ====================
			"/api/multi-agent/profiles": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Multi-Agent Markdown"},
					"summary":     "list orchestration configs",
					"description": "list all primary agents (orchestration configs) in the agents directory, available to conversations, project defaults, batch queues, and workflow agent nodes (agent_profile).",
					"operationId": "listAgentProfiles",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"profiles": map[string]interface{}{
												"type": "array",
												"items": map[string]interface{}{
													"type": "object",
													"properties": map[string]interface{}{
														"id":          map[string]interface{}{"type": "string", "description": "orchestration config ID"},
														"name":        map[string]interface{}{"type": "string"},
														"description": map[string]interface{}{"type": "string"},
														"mode":        map[string]interface{}{"type": "string", "enum": []string{"deep", "plan_execute", "supervisor"}},
														"subagents":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "sub-agent allowlist; empty means all"},
														"is_default":  map[string]interface{}{"type": "boolean", "description": "whether it is the default primary agent for the mode"},
														"filename":    map[string]interface{}{"type": "string"},
													},
												},
											},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/multi-agent/markdown-agents": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Multi-Agent Markdown"},
					"summary":     "list Markdown agents",
					"description": "get the list of all multi-agent Markdown definition files.",
					"operationId": "listMarkdownAgents",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"agents": map[string]interface{}{
												"type": "array",
												"items": map[string]interface{}{
													"type": "object",
													"properties": map[string]interface{}{
														"filename":        map[string]interface{}{"type": "string", "description": "file name"},
														"id":              map[string]interface{}{"type": "string", "description": "agent ID"},
														"name":            map[string]interface{}{"type": "string", "description": "agent name"},
														"description":     map[string]interface{}{"type": "string", "description": "agent description"},
														"is_orchestrator": map[string]interface{}{"type": "boolean", "description": "whether it is the orchestrator"},
														"kind":            map[string]interface{}{"type": "string", "description": "orchestration type"},
														"mode":            map[string]interface{}{"type": "string", "description": "primary agent orchestration mode: deep | plan_execute | supervisor"},
														"subagents":       map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "sub-agent IDs the primary agent may delegate to; empty means all"},
														"default":         map[string]interface{}{"type": "boolean", "description": "whether the file declares this agent as the mode's default primary agent"},
														"is_default":      map[string]interface{}{"type": "boolean", "description": "whether the agent is the mode's effective default primary agent after parsing"},
														"error":           map[string]interface{}{"type": "string", "description": "non-empty means the file was not loaded"},
													},
												},
											},
											"dir": map[string]interface{}{"type": "string", "description": "agent definition directory path"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
				"post": map[string]interface{}{
					"tags":        []string{"Multi-Agent Markdown"},
					"summary":     "create a Markdown agent",
					"description": "create a new multi-agent Markdown definition file.",
					"operationId": "createMarkdownAgent",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"name"},
									"properties": map[string]interface{}{
										"filename":       map[string]interface{}{"type": "string", "description": "file name (optional, auto-generated)"},
										"id":             map[string]interface{}{"type": "string", "description": "agent ID"},
										"name":           map[string]interface{}{"type": "string", "description": "agent name"},
										"description":    map[string]interface{}{"type": "string", "description": "agent description"},
										"tools":          map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "available tools list"},
										"instruction":    map[string]interface{}{"type": "string", "description": "agent instructions"},
										"bind_role":      map[string]interface{}{"type": "string", "description": "bound role"},
										"max_iterations": map[string]interface{}{"type": "integer", "description": "maximum iteration count"},
										"kind":           map[string]interface{}{"type": "string", "description": "orchestration type"},
										"raw":            map[string]interface{}{"type": "string", "description": "raw markdown content"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "created successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"filename": map[string]interface{}{"type": "string"},
											"message":  map[string]interface{}{"type": "string", "example": "created"},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},
			"/api/multi-agent/markdown-agents/{filename}": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Multi-Agent Markdown"},
					"summary":     "get Markdown agent details",
					"description": "get the detailed content of the specified Markdown agent definition file.",
					"operationId": "getMarkdownAgent",
					"parameters": []map[string]interface{}{
						{"name": "filename", "in": "path", "required": true, "description": "file name", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"filename":        map[string]interface{}{"type": "string"},
											"raw":             map[string]interface{}{"type": "string", "description": "raw markdown content"},
											"id":              map[string]interface{}{"type": "string"},
											"name":            map[string]interface{}{"type": "string"},
											"description":     map[string]interface{}{"type": "string"},
											"tools":           map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
											"instruction":     map[string]interface{}{"type": "string"},
											"bind_role":       map[string]interface{}{"type": "string"},
											"max_iterations":  map[string]interface{}{"type": "integer"},
											"kind":            map[string]interface{}{"type": "string"},
											"is_orchestrator": map[string]interface{}{"type": "boolean"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the agent does not exist"},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Multi-Agent Markdown"},
					"summary":     "update the Markdown agent",
					"description": "update the specified Markdown agent definition.",
					"operationId": "updateMarkdownAgent",
					"parameters": []map[string]interface{}{
						{"name": "filename", "in": "path", "required": true, "description": "file name", "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"name":           map[string]interface{}{"type": "string"},
										"description":    map[string]interface{}{"type": "string"},
										"tools":          map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
										"instruction":    map[string]interface{}{"type": "string"},
										"bind_role":      map[string]interface{}{"type": "string"},
										"max_iterations": map[string]interface{}{"type": "integer"},
										"kind":           map[string]interface{}{"type": "string"},
										"raw":            map[string]interface{}{"type": "string"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "updated successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{"type": "string", "example": "saved"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the agent does not exist"},
					},
				},
				"delete": map[string]interface{}{
					"tags":        []string{"Multi-Agent Markdown"},
					"summary":     "delete the Markdown agent",
					"description": "delete the specified Markdown agent definition file.",
					"operationId": "deleteMarkdownAgent",
					"parameters": []map[string]interface{}{
						{"name": "filename", "in": "path", "required": true, "description": "file name", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "deleted successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{"type": "string", "example": "deleted"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the agent does not exist"},
					},
				},
			},

			// ==================== Skills管理 - 缺失端点 ====================
			"/api/skills/{name}/files": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "list skill package files",
					"description": "get all files under the specified skill package directory.",
					"operationId": "listSkillPackageFiles",
					"parameters": []map[string]interface{}{
						{"name": "name", "in": "path", "required": true, "description": "skill name/ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"files": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "file path list"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the skill does not exist"},
					},
				},
			},
			"/api/skills/{name}/file": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "get skill package file content",
					"description": "read the specified skill package file.",
					"operationId": "getSkillPackageFile",
					"parameters": []map[string]interface{}{
						{"name": "name", "in": "path", "required": true, "description": "skill name/ID", "schema": map[string]interface{}{"type": "string"}},
						{"name": "path", "in": "query", "required": true, "description": "file relative path", "schema": map[string]interface{}{"type": "string"}},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"path":    map[string]interface{}{"type": "string", "description": "file path"},
											"content": map[string]interface{}{"type": "string", "description": "file content"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
						"404": map[string]interface{}{"description": "the file does not exist"},
					},
				},
				"put": map[string]interface{}{
					"tags":        []string{"Skills Management"},
					"summary":     "write skill package file",
					"description": "write or update file content in the skill package.",
					"operationId": "putSkillPackageFile",
					"parameters": []map[string]interface{}{
						{"name": "name", "in": "path", "required": true, "description": "skill name/ID", "schema": map[string]interface{}{"type": "string"}},
					},
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"path"},
									"properties": map[string]interface{}{
										"path":    map[string]interface{}{"type": "string", "description": "file relative path"},
										"content": map[string]interface{}{"type": "string", "description": "file content"},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "saved successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"message": map[string]interface{}{"type": "string", "example": "saved"},
											"path":    map[string]interface{}{"type": "string"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 监控 - 缺失端点 ====================
			"/api/monitor/executions/names": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"Monitoring"},
					"summary":     "batch-get tool names",
					"description": "batch-fetch the tool names for a list of execution IDs, eliminating the frontend N+1 request problem.",
					"operationId": "batchGetToolNames",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"ids"},
									"properties": map[string]interface{}{
										"ids": map[string]interface{}{
											"type":        "array",
											"items":       map[string]interface{}{"type": "string"},
											"description": "list of execution record IDs",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully; returns the execution-ID-to-tool-name mapping",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type":                 "object",
										"additionalProperties": map[string]interface{}{"type": "string"},
										"description":          "keys are execution IDs, values are tool names",
										"example":              map[string]interface{}{"exec-001": "nmap", "exec-002": "sqlmap"},
									},
								},
							},
						},
						"400": map[string]interface{}{"description": "invalid parameters"},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			// ==================== 知识库 - 缺失端点 ====================
			"/api/knowledge/stats": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"Knowledge Base"},
					"summary":     "get knowledge base statistics",
					"description": "get overall knowledge base statistics, including category count and entry count.",
					"operationId": "getKnowledgeStats",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "fetched successfully",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"type": "object",
										"properties": map[string]interface{}{
											"enabled":          map[string]interface{}{"type": "boolean", "description": "whether the knowledge base is enabled"},
											"total_categories": map[string]interface{}{"type": "integer", "description": "total category count"},
											"total_items":      map[string]interface{}{"type": "integer", "description": "total entry count"},
										},
									},
								},
							},
						},
						"401": map[string]interface{}{"description": "unauthorized"},
					},
				},
			},

			"/api/mcp": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"MCP"},
					"summary":     "MCP endpoint",
					"description": "MCP (Model Context Protocol) endpoint for handling MCP protocol requests.\n**Protocol overview**:\nThis endpoint follows the JSON-RPC 2.0 specification and supports:\n**1. initialize** - initialize the MCP connection\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"init-1\",\n  \"method\": \"initialize\",\n  \"params\": {\n    \"protocolVersion\": \"2024-11-05\",\n    \"capabilities\": {},\n    \"clientInfo\": {\n      \"name\": \"MyClient\",\n      \"version\": \"1.0.0\"\n    }\n  }\n}\n```\n**2. tools/list** - list all available tools\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"list-1\",\n  \"method\": \"tools/list\",\n  \"params\": {}\n}\n```\n**3. tools/call** - invoke a tool\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"call-1\",\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"nmap\",\n    \"arguments\": {\n      \"target\": \"192.168.1.1\",\n      \"ports\": \"80,443\"\n    }\n  }\n}\n```\n**4. prompts/list** - list all prompt templates\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"prompts-list-1\",\n  \"method\": \"prompts/list\",\n  \"params\": {}\n}\n```\n**5. prompts/get** - fetch a prompt template\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"prompt-get-1\",\n  \"method\": \"prompts/get\",\n  \"params\": {\n    \"name\": \"prompt-name\",\n    \"arguments\": {}\n  }\n}\n```\n**6. resources/list** - list all resources\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"resources-list-1\",\n  \"method\": \"resources/list\",\n  \"params\": {}\n}\n```\n**7. resources/read** - read resource content\n```json\n{\n  \"jsonrpc\": \"2.0\",\n  \"id\": \"resource-read-1\",\n  \"method\": \"resources/read\",\n  \"params\": {\n    \"uri\": \"resource://example\"\n  }\n}\n```\n**Error codes**:\n- `-32700`: Parse error - invalid JSON\n- `-32600`: Invalid Request - malformed request\n- `-32601`: Method not found - the method does not exist\n- `-32603`: Internal error - internal error",
					"operationId": "mcpEndpoint",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"$ref": "#/components/schemas/MCPMessage",
								},
								"examples": map[string]interface{}{
									"listTools": map[string]interface{}{
										"summary":     "list all tools",
										"description": "get the list of all MCP tools available in the system",
										"value": map[string]interface{}{
											"jsonrpc": "2.0",
											"id":      "list-tools-1",
											"method":  "tools/list",
											"params":  map[string]interface{}{},
										},
									},
									"callTool": map[string]interface{}{
										"summary":     "invoke a tool",
										"description": "invoke the specified MCP tool",
										"value": map[string]interface{}{
											"jsonrpc": "2.0",
											"id":      "call-tool-1",
											"method":  "tools/call",
											"params": map[string]interface{}{
												"name": "nmap",
												"arguments": map[string]interface{}{
													"target": "192.168.1.1",
													"ports":  "80,443",
												},
											},
										},
									},
									"initialize": map[string]interface{}{
										"summary":     "initialize the connection",
										"description": "initialize the MCP connection and fetch server capabilities",
										"value": map[string]interface{}{
											"jsonrpc": "2.0",
											"id":      "init-1",
											"method":  "initialize",
											"params": map[string]interface{}{
												"protocolVersion": "2024-11-05",
												"capabilities":    map[string]interface{}{},
												"clientInfo": map[string]interface{}{
													"name":    "MyClient",
													"version": "1.0.0",
												},
											},
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "MCP response (JSON-RPC 2.0 format)",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/MCPResponse",
									},
									"examples": map[string]interface{}{
										"success": map[string]interface{}{
											"summary":     "successful response",
											"description": "example response of a successful tool call",
											"value": map[string]interface{}{
												"jsonrpc": "2.0",
												"id":      "call-tool-1",
												"result": map[string]interface{}{
													"content": []map[string]interface{}{
														{
															"type": "text",
															"text": "tool execution result...",
														},
													},
													"isError": false,
												},
											},
										},
										"error": map[string]interface{}{
											"summary":     "error response",
											"description": "example response of a failed tool call",
											"value": map[string]interface{}{
												"jsonrpc": "2.0",
												"id":      "call-tool-1",
												"error": map[string]interface{}{
													"code":    -32601,
													"message": "Tool not found",
													"data":    "the tool 'unknown-tool' does not exist",
												},
											},
										},
									},
								},
							},
						},
						"400": map[string]interface{}{
							"description": "malformed request (JSON parsing failed)",
							"content": map[string]interface{}{
								"application/json": map[string]interface{}{
									"schema": map[string]interface{}{
										"$ref": "#/components/schemas/MCPResponse",
									},
									"example": map[string]interface{}{
										"id": nil,
										"error": map[string]interface{}{
											"code":    -32700,
											"message": "Parse error",
											"data":    "unexpected end of JSON input",
										},
										"jsonrpc": "2.0",
									},
								},
							},
						},
						"401": map[string]interface{}{
							"description": "unauthorized; a valid token is required",
						},
						"405": map[string]interface{}{
							"description": "method not allowed (only POST requests are supported)",
						},
					},
				},
			},
			"/api/system/update": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "inspect the source version of this installation",
					"description": "read the installation directory's own git worktree (branch, remote, current commit, local changes, Go toolchain availability, rollback points) without any network requests",
					"operationId": "getUpdateStatus",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "installation status and the most recent update job",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/system/update/check": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "check whether this installation's update source has new commits",
					"description": "Fetch the default branch of the configured update source repository (unset = the official repository https://github.com/Sycun/CyberStrikeAI.git) and report behind/ahead commit counts plus the new commit list. On check failure it returns 200 with checkError instead of claiming 'already up to date'.",
					"operationId": "checkUpdate",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "check result (checkError present means the check did not succeed)",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/system/update/apply": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "update the source and rebuild in one step",
					"description": "Fast-forward to the latest commit of the update source repository's default branch, rebuild the binary, and swap it in atomically (the old binary is kept as .prev for rollback). Requests are rejected with the conflict named when local source files were modified or the branch diverged; operator content such as roles/skills/tools/agents/bundles/knowledge_base/data/config.yaml is stashed before the merge and restored afterwards, with preserved files listed in keptContent. The request returns a job_id immediately; poll GET /api/system/update/job for progress. Returns 409 when a task is already running.",
					"operationId": "applyUpdate",
					"requestBody": map[string]interface{}{
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type": "object",
									"properties": map[string]interface{}{
										"restart": map[string]interface{}{
											"type":        "boolean",
											"description": "after a successful update and build, automatically switch to the new binary; requires canRestart, default false",
										},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"202": map[string]interface{}{
							"description": "the task was accepted; returns a job_id",
						},
						"400": map[string]interface{}{
							"description": "invalid request body, or a restart was requested but this launch has no restart hook",
						},
						"409": map[string]interface{}{
							"description": "an update is already in progress",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/system/update/job": map[string]interface{}{
				"get": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "check the update job progress",
					"description": "return the status, line-by-line progress steps, result, and failure of the running or latest update job; job is null when no update has ever run",
					"operationId": "getUpdateJob",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "task status",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/system/update/rollback": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "roll back to before this update",
					"description": "revert to the old commit recorded by the previous update and swap back the binary kept before the swap-in. Returns 409 rather than discarding post-update work when HEAD has moved since that update or local source changes exist.",
					"operationId": "rollbackUpdate",
					"responses": map[string]interface{}{
						"200": map[string]interface{}{
							"description": "rolled back",
						},
						"409": map[string]interface{}{
							"description": "no rollback record, an update in progress, or HEAD has moved since the update",
						},
						"401": map[string]interface{}{
							"description": "unauthorized",
						},
					},
				},
			},
			"/api/system/update/rollback/job": map[string]interface{}{
				"post": map[string]interface{}{
					"tags":        []string{"System Update"},
					"summary":     "roll back to the user-confirmed previous version",
					"operationId": "startRollbackJob",
					"requestBody": map[string]interface{}{
						"required": true,
						"content": map[string]interface{}{
							"application/json": map[string]interface{}{
								"schema": map[string]interface{}{
									"type":     "object",
									"required": []string{"targetCommit"},
									"properties": map[string]interface{}{
										"targetCommit": map[string]interface{}{"type": "string", "description": "the full rollbackTo commit confirmed on the settings page; re-verified when the job runs."},
										"restart":      map[string]interface{}{"type": "boolean", "description": "restart automatically after rollback when needed; requires targetCommit and canRestart."},
									},
								},
							},
						},
					},
					"responses": map[string]interface{}{
						"202": map[string]interface{}{"description": "the task was accepted; returns a job_id — poll GET /api/system/update/job for results"},
						"400": map[string]interface{}{"description": "invalid rollback target or the launch method does not support automatic restart"},
						"409": map[string]interface{}{"description": "a task is already running or the deployment is containerized"},
					},
				},
			},
		},
	}

	addAgentRunSpec(spec)
	c.JSON(http.StatusOK, spec)
}

// GetConversationResults 获取对话结果（OpenAPI端点）
// 注意：创建对话和获取对话详情直接使用标准的 /api/conversations 端点
// 这个端点只是为了提供结果聚合功能
func (h *OpenAPIHandler) GetConversationResults(c *gin.Context) {
	conversationID := c.Param("id")

	// 验证对话是否存在
	conv, err := h.db.GetConversation(conversationID)
	if err != nil {
		h.logger.Error("failed to fetch the conversation", zap.Error(err))
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation does not exist"})
		return
	}

	// 获取消息列表
	messages, err := h.db.GetMessages(conversationID)
	if err != nil {
		h.logger.Error("failed to fetch the message", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// 获取漏洞列表
	vulnList, err := h.db.ListVulnerabilities(1000, 0, database.VulnerabilityListFilter{ConversationID: conversationID})
	if err != nil {
		h.logger.Warn("failed to fetch the vulnerability list", zap.Error(err))
		vulnList = []*database.Vulnerability{}
	}
	vulnerabilities := make([]database.Vulnerability, len(vulnList))
	for i, v := range vulnList {
		vulnerabilities[i] = *v
	}

	// 获取执行结果（历史大结果由 Agent reduction 落盘，此处不再聚合文件存储）
	executionResults := []map[string]interface{}{}

	response := map[string]interface{}{
		"conversationId":   conv.ID,
		"messages":         messages,
		"vulnerabilities":  vulnerabilities,
		"executionResults": executionResults,
	}

	c.JSON(http.StatusOK, response)
}

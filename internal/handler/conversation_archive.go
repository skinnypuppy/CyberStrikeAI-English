package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/conversation/archive"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/multiagent"
	"cyberstrike-ai/internal/openai"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// ConversationLedgerSummarizer abstracts Pi-backed LLM generation for project ledger extraction.
type ConversationLedgerSummarizer interface {
	SummarizeConversationLedger(ctx context.Context, conversationID, aiChannelID, systemPrompt, userPrompt string) (*project.ConversationLedgerDraft, error)
}

// SetLedgerSummarizer attaches the Pi-backed LLM summarizer to ConversationHandler.
func (h *ConversationHandler) SetLedgerSummarizer(s ConversationLedgerSummarizer) {
	h.summarizer = s
}

// SummarizeConversationLedger runs a bounded single-shot structured JSON completion via Pi Runtime,
// honoring channel selection, configured failover channels, and transient retries.
func (h *AgentHandler) SummarizeConversationLedger(ctx context.Context, conversationID, aiChannelID, systemPrompt, userPrompt string) (*project.ConversationLedgerDraft, error) {
	if h == nil || h.config == nil {
		return nil, fmt.Errorf("is not ready")
	}
	cfgSnapshot, _, err := h.configForAIChannel(strings.TrimSpace(aiChannelID))
	if err != nil {
		return nil, err
	}
	model := cfgSnapshot.OpenAI
	model.Reasoning.Mode = "off"

	var fallbacks []config.OpenAIConfig
	for _, rawID := range cfgSnapshot.MultiAgent.Runtime.ModelFailoverChannels {
		fbID := strings.TrimSpace(rawID)
		if fbID == "" {
			continue
		}
		if fbCfg, _, ok := cfgSnapshot.ResolveAIChannel(fbID); ok {
			fbCfg.Reasoning.Mode = "off"
			fallbacks = append(fallbacks, fbCfg)
		}
	}

	extra := map[string]any{"temperature": 0}
	provider := strings.ToLower(strings.TrimSpace(model.Provider))
	if (provider == "" || provider == "openai" || provider == "openai_compatible") && !model.OpenAIToolsRequireResponses() {
		extra["response_format"] = map[string]any{"type": "json_object"}
	}

	callCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	callCtx = openai.WithSessionID(callCtx, "conversation-archive-ledger/"+strings.TrimSpace(conversationID))

	maxTokens := 3072
	if eff := model.MaxCompletionTokensEffective(); eff > 0 && eff < maxTokens {
		maxTokens = eff
	}

	raw, err := multiagent.CompleteTextWithRuntime(callCtx, cfgSnapshot.AgentRuntime, model, multiagent.SingleShot{
		SystemPrompt:     systemPrompt,
		Message:          userPrompt,
		MaxTokens:        maxTokens,
		ExtraFields:      extra,
		FallbackChannels: fallbacks,
		RetryMax:         cfgSnapshot.MultiAgent.Runtime.ModelRetryMaxRetries,
		RetryMaxDelaySec: cfgSnapshot.MultiAgent.Runtime.ModelRetryMaxBackoffSec,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to call the model to distill the project ledger: %w", err)
	}
	return project.ParseLedgerDraftJSON(raw)
}

// GenerateFlywheelText runs a bounded single-shot completion via Pi Runtime for Data Flywheel distillation and offline evaluation.
func (h *AgentHandler) GenerateFlywheelText(ctx context.Context, aiChannelID, systemPrompt, userPrompt string) (string, error) {
	if h == nil || h.config == nil {
		return "", fmt.Errorf("is not ready")
	}
	var baseCfg *config.Config
	if h.deepAssessmentRuntime != nil && h.deepAssessmentRuntime.snapshot != nil {
		if snap, snapErr := h.deepAssessmentRuntime.snapshot(); snapErr == nil && snap != nil {
			baseCfg = snap
		}
	}
	var cfgSnapshot *config.Config
	if baseCfg != nil {
		oa, resolvedID, ok := baseCfg.ResolveAIChannel(strings.TrimSpace(aiChannelID))
		if !ok {
			return "", fmt.Errorf("does not exist: %s", resolvedID)
		}
		cp := *baseCfg
		cp.OpenAI = oa
		cfgSnapshot = &cp
	} else {
		var err error
		cfgSnapshot, _, err = h.configForAIChannel(strings.TrimSpace(aiChannelID))
		if err != nil {
			return "", err
		}
	}
	model := cfgSnapshot.OpenAI
	model.Reasoning.Mode = "off"

	var fallbacks []config.OpenAIConfig
	for _, rawID := range cfgSnapshot.MultiAgent.Runtime.ModelFailoverChannels {
		fbID := strings.TrimSpace(rawID)
		if fbID == "" {
			continue
		}
		if fbCfg, _, ok := cfgSnapshot.ResolveAIChannel(fbID); ok {
			fbCfg.Reasoning.Mode = "off"
			fallbacks = append(fallbacks, fbCfg)
		}
	}

	callCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	callCtx = openai.WithSessionID(callCtx, "flywheel/single-shot")

	maxTokens := 3072
	if eff := model.MaxCompletionTokensEffective(); eff > 0 && eff < maxTokens {
		maxTokens = eff
	}

	return multiagent.CompleteTextWithRuntime(callCtx, cfgSnapshot.AgentRuntime, model, multiagent.SingleShot{
		SystemPrompt:     systemPrompt,
		Message:          userPrompt,
		MaxTokens:        maxTokens,
		ExtraFields:      map[string]any{"temperature": 0},
		FallbackChannels: fallbacks,
		RetryMax:         cfgSnapshot.MultiAgent.Runtime.ModelRetryMaxRetries,
		RetryMaxDelaySec: cfgSnapshot.MultiAgent.Runtime.ModelRetryMaxBackoffSec,
	})
}

type setConversationArchivedRequest struct {
	Archived *bool `json:"archived"`
}

// SetConversationArchived PUT /api/conversations/:id/archive
func (h *ConversationHandler) SetConversationArchived(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversation id required"})
		return
	}
	var req setConversationArchivedRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Archived == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the archived field is required (true or false)"})
		return
	}
	conv, err := h.archiveChanges().Set(id, *req.Archived)
	if errors.Is(err, archive.ErrRunning) {
		c.JSON(http.StatusConflict, gin.H{"error": "the conversation is running a task; stop it before archiving"})
		return
	}
	if err != nil {
		h.writeArchiveError(c, err)
		return
	}
	if h.audit != nil {
		action := "restore"
		msg := "restore archived conversation"
		if *req.Archived {
			action = "archive"
			msg = "archive conversation"
		}
		h.audit.RecordOK(c, "conversation", action, msg, "conversation", id, map[string]any{
			"archived":   conv.Archived,
			"project_id": conv.ProjectID,
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"archived":     conv.Archived,
		"archivedAt":   conv.ArchivedAt,
		"conversation": conv,
	})
}

type previewArchiveLedgerRequest struct {
	ProjectID   string `json:"projectId"`
	AIChannelID string `json:"aiChannelId"`
}

// PreviewConversationArchiveLedger POST /api/conversations/:id/archive-ledger/preview
func (h *ConversationHandler) PreviewConversationArchiveLedger(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if h.summarizer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ledger summary service not initialized"})
		return
	}
	var req previewArchiveLedgerRequest
	_ = c.ShouldBindJSON(&req)

	conv, err := h.db.GetConversationLite(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation does not exist"})
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		projectID = strings.TrimSpace(conv.ProjectID)
	}
	if projectID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this conversation is not bound to a project; specify the target project before distilling the project ledger"})
		return
	}

	vis, assetAccess, ok := h.authorizeConversationLedgerAccess(c, id, projectID)
	if !ok {
		return
	}

	preview, err := project.GenerateConversationLedgerPreview(
		c.Request.Context(),
		h.db,
		projectID,
		id,
		vis,
		assetAccess,
		func(ctx context.Context, sys, user string) (*project.ConversationLedgerDraft, error) {
			return h.summarizer.SummarizeConversationLedger(ctx, id, req.AIChannelID, sys, user)
		},
	)
	if err != nil {
		h.writeArchiveLedgerError(c, err)
		return
	}
	c.JSON(http.StatusOK, preview)
}

type commitArchiveLedgerRequest struct {
	ProjectID    string                       `json:"projectId"`
	AIChannelID  string                       `json:"aiChannelId"`
	Digest       string                       `json:"digest"`
	Items        []project.LedgerProposalItem `json:"items"`
	AutoGenerate bool                         `json:"autoGenerate"`
	Archive      *bool                        `json:"archive"`
}

// CommitConversationArchiveLedger POST /api/conversations/:id/archive-ledger/commit
func (h *ConversationHandler) CommitConversationArchiveLedger(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	var req commitArchiveLedgerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	conv, err := h.db.GetConversationLite(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation does not exist"})
		return
	}

	archive := true
	if req.Archive != nil {
		archive = *req.Archive
	}
	if archive && h.isConversationTaskRunning(id) {
		c.JSON(http.StatusConflict, gin.H{"error": "the conversation is running a task; stop it before archiving"})
		return
	}
	if archive {
		if busyErr := h.db.CheckConversationAssessmentBusy(id); busyErr != nil {
			h.writeArchiveError(c, busyErr)
			return
		}
	}

	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		projectID = strings.TrimSpace(conv.ProjectID)
	}
	if projectID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "this conversation is not bound to a project; specify the target project before distilling into the project ledger"})
		return
	}

	vis, assetAccess, ok := h.authorizeConversationLedgerAccess(c, id, projectID)
	if !ok {
		return
	}

	items := req.Items
	digest := req.Digest
	if req.AutoGenerate {
		if h.summarizer == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ledger summary service not initialized"})
			return
		}
		preview, genErr := project.GenerateConversationLedgerPreview(
			c.Request.Context(),
			h.db,
			projectID,
			id,
			vis,
			assetAccess,
			func(ctx context.Context, sys, user string) (*project.ConversationLedgerDraft, error) {
				return h.summarizer.SummarizeConversationLedger(ctx, id, req.AIChannelID, sys, user)
			},
		)
		if genErr != nil {
			h.writeArchiveLedgerError(c, genErr)
			return
		}
		items = preview.Items
		if strings.TrimSpace(digest) == "" {
			digest = preview.Digest
		}
	}

	session, hasSession := security.CurrentSession(c)
	allowAssetWrite := !hasSession || security.SessionHasPermission(c, "asset:write")
	allowGlobalAssets := !hasSession || session.ScopeFor("asset:write") == database.RBACScopeAll

	result, err := project.CommitConversationLedger(h.db, project.ConversationLedgerCommitOptions{
		ProjectID:            projectID,
		ConversationID:       id,
		Digest:               digest,
		Items:                items,
		ArchiveConversation:  archive,
		BindProjectIfUnbound: true,
		OwnerUserID:          session.UserID,
		AllowAssetWrite:      allowAssetWrite,
		AllowGlobalAssets:    allowGlobalAssets,
	})
	if err != nil {
		h.writeArchiveLedgerError(c, err)
		return
	}

	if h.audit != nil {
		h.audit.RecordOK(c, "conversation", "summarize_archive", "summarize conversation into the project ledger and archive", "conversation", id, map[string]any{
			"project_id":    projectID,
			"archived":      result.Archived,
			"facts_created": result.FactsCreated,
			"facts_updated": result.FactsUpdated,
			"fact_keys":     result.FactKeys,
		})
	}
	c.JSON(http.StatusOK, result)
}

type batchArchiveConversationsRequest struct {
	IDs         []string `json:"ids" binding:"required"`
	Archived    *bool    `json:"archived"`
	Summarize   bool     `json:"summarize"`
	ProjectID   string   `json:"projectId"`
	AIChannelID string   `json:"aiChannelId"`
}

func (h *ConversationHandler) archiveChanges() archive.Changes[database.Conversation] {
	return archive.Changes[database.Conversation]{Running: h.isConversationTaskRunning, Save: h.db.SetConversationArchived}
}

// BatchArchiveConversations POST /api/conversations/batch-archive
func (h *ConversationHandler) BatchArchiveConversations(c *gin.Context) {
	var req batchArchiveConversationsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	archived := true
	if req.Archived != nil {
		archived = *req.Archived
	}
	ids, err := archive.IDs(req.IDs, archived, req.Summarize)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, hasSession := security.CurrentSession(c)
	allowed := func(id string) bool {
		return !hasSession || h.db.UserCanAccessResource(session.UserID, session.ScopeFor("chat:write"), "conversation", id)
	}
	if !req.Summarize {
		result := h.archiveChanges().Batch(ids, archived, allowed)
		h.writeBatchArchiveResult(c, result, archived, false, 0, 0)
		return
	}
	if h.summarizer == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ledger summary service not initialized"})
		return
	}

	canReadChat := !hasSession || security.SessionHasPermission(c, "chat:read")
	canWriteProject := !hasSession || security.SessionHasPermission(c, "project:write")
	allowAssetWrite := !hasSession || security.SessionHasPermission(c, "asset:write")
	allowGlobalAssets := !hasSession || session.ScopeFor("asset:write") == database.RBACScopeAll

	var vis database.FactVisibility
	var assetAccess database.RBACListAccess
	if hasSession && session.UserID != "" {
		if resolved, err := h.db.FactVisibilityFor(session.UserID); err == nil {
			vis = resolved
		}
		if security.SessionHasPermission(c, "asset:read") {
			assetAccess = database.RBACListAccess{UserID: session.UserID, Scope: session.ScopeFor("asset:read")}
		}
	} else {
		vis = database.FactVisibility{
			CanReadProjects: true, ProjectScope: database.RBACScopeAll,
			CanReadConversations: true, ConversationScope: database.RBACScopeAll,
		}
		assetAccess = database.RBACListAccess{Scope: database.RBACScopeAll}
	}

	succeeded := make([]string, 0, len(ids))
	failed := make([]archive.Failure, 0)
	factsCreated := 0
	factsUpdated := 0

	for _, id := range ids {
		if !allowed(id) {
			failed = append(failed, archive.Failure{ID: id, Error: "no permission to modify conversation"})
			continue
		}
		if archived && h.isConversationTaskRunning(id) {
			failed = append(failed, archive.Failure{ID: id, Error: "conversation is running a task"})
			continue
		}

		if !canReadChat || (hasSession && !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("chat:read"), "conversation", id)) {
			failed = append(failed, archive.Failure{ID: id, Error: "no permission to read conversation content"})
			continue
		}
		conv, err := h.db.GetConversationLite(id)
		if err != nil {
			failed = append(failed, archive.Failure{ID: id, Error: err.Error()})
			continue
		}
		if busyErr := h.db.CheckConversationAssessmentBusy(id); busyErr != nil {
			failed = append(failed, archive.Failure{ID: id, Error: busyErr.Error()})
			continue
		}

		targetProjectID := strings.TrimSpace(conv.ProjectID)
		if targetProjectID == "" {
			targetProjectID = strings.TrimSpace(req.ProjectID)
		}
		if targetProjectID == "" {
			failed = append(failed, archive.Failure{ID: id, Error: "conversation not bound to a project; cannot distill into the project ledger"})
			continue
		}
		if !canWriteProject || (hasSession && !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", targetProjectID)) {
			failed = append(failed, archive.Failure{ID: id, Error: "no write permission on target project"})
			continue
		}

		preview, genErr := project.GenerateConversationLedgerPreview(
			c.Request.Context(),
			h.db,
			targetProjectID,
			id,
			vis,
			assetAccess,
			func(ctx context.Context, sys, user string) (*project.ConversationLedgerDraft, error) {
				return h.summarizer.SummarizeConversationLedger(ctx, id, req.AIChannelID, sys, user)
			},
		)
		if genErr != nil {
			failed = append(failed, archive.Failure{ID: id, Error: genErr.Error()})
			continue
		}
		commitRes, commitErr := project.CommitConversationLedger(h.db, project.ConversationLedgerCommitOptions{
			ProjectID:            targetProjectID,
			ConversationID:       id,
			Digest:               preview.Digest,
			Items:                preview.Items,
			ArchiveConversation:  true,
			BindProjectIfUnbound: true,
			OwnerUserID:          session.UserID,
			AllowAssetWrite:      allowAssetWrite,
			AllowGlobalAssets:    allowGlobalAssets,
		})
		if commitErr != nil {
			failed = append(failed, archive.Failure{ID: id, Error: commitErr.Error()})
			continue
		}
		factsCreated += commitRes.FactsCreated
		factsUpdated += commitRes.FactsUpdated
		succeeded = append(succeeded, id)
	}

	h.writeBatchArchiveResult(c, archive.Result{Succeeded: succeeded, Failed: failed}, archived, true, factsCreated, factsUpdated)
}

func (h *ConversationHandler) writeBatchArchiveResult(c *gin.Context, result archive.Result, archived, summarize bool, factsCreated, factsUpdated int) {
	succeeded, failed := result.Succeeded, result.Failed
	if h.audit != nil && len(succeeded) > 0 {
		action := "batch_archive"
		if !archived {
			action = "batch_restore"
		} else if summarize {
			action = "batch_summarize_archive"
		}
		h.audit.RecordOK(c, "conversation", action, "batch archive/restore conversations", "conversation", strings.Join(succeeded, ","), map[string]any{
			"count":         len(succeeded),
			"failed":        len(failed),
			"summarize":     summarize,
			"facts_created": factsCreated,
			"facts_updated": factsUpdated,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"succeeded":     succeeded,
		"failed":        failed,
		"archived":      archived,
		"facts_created": factsCreated,
		"facts_updated": factsUpdated,
	})
}

func (h *ConversationHandler) authorizeConversationLedgerAccess(c *gin.Context, conversationID, projectID string) (database.FactVisibility, database.RBACListAccess, bool) {
	session, hasSession := security.CurrentSession(c)
	if !hasSession || session.UserID == "" {
		return database.FactVisibility{
			CanReadProjects:      true,
			ProjectScope:         database.RBACScopeAll,
			CanReadConversations: true,
			ConversationScope:    database.RBACScopeAll,
		}, database.RBACListAccess{Scope: database.RBACScopeAll}, true
	}
	if !security.SessionHasPermission(c, "chat:read") ||
		!h.db.UserCanAccessResource(session.UserID, session.ScopeFor("chat:read"), "conversation", conversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "missing permission to read conversation content"})
		return database.FactVisibility{}, database.RBACListAccess{}, false
	}
	if !security.SessionHasPermission(c, "project:write") ||
		!h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "missing target project write permission (project:write)"})
		return database.FactVisibility{}, database.RBACListAccess{}, false
	}
	vis, err := h.db.FactVisibilityFor(session.UserID)
	if err != nil {
		vis = database.FactVisibility{
			UserID:               session.UserID,
			CanReadProjects:      true,
			ProjectScope:         session.ScopeFor("project:write"),
			CanReadConversations: true,
			ConversationScope:    session.ScopeFor("chat:read"),
		}
	}
	var assetAccess database.RBACListAccess
	if security.SessionHasPermission(c, "asset:read") {
		assetAccess = database.RBACListAccess{
			UserID: session.UserID,
			Scope:  session.ScopeFor("asset:read"),
		}
	}
	return vis, assetAccess, true
}

func (h *ConversationHandler) isConversationTaskRunning(conversationID string) bool {
	if h.taskState == nil {
		return false
	}
	running, _ := h.taskState.ConversationTaskRuntimeState(conversationID)
	return running
}

func (h *ConversationHandler) writeArchiveError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, database.ErrConversationNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrConversationArchiveBusy):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrWebShellConversationArchiveUnsupported):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		h.logger.Error("对话归档状态更新失败", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	}
}

func (h *ConversationHandler) writeArchiveLedgerError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, database.ErrProjectNotFound), errors.Is(err, database.ErrConversationNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, project.ErrProjectArchivedForLedger), errors.Is(err, project.ErrConversationProjectClash),
		errors.Is(err, database.ErrWebShellConversationArchiveUnsupported):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrConversationArchiveBusy):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		h.logger.Warn("对话总结至项目账本失败", zap.Error(err))
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
	}
}

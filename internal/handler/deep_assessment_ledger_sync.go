package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/security"

	"github.com/gin-gonic/gin"
)

type syncDeepAssessmentLedgerRequest struct {
	ArchiveConversations *bool `json:"archiveConversations"`
	SyncLedger           *bool `json:"syncLedger"`
}

// SyncDeepAssessmentProjectLedger POST /api/deep-assessments/:id/sync-ledger
// Consolidates negative/ruled-out coverage records and closed hypotheses from a paused/completed/archived
// deep assessment into shared project test/* ledger facts, and optionally archives its step conversations.
func (h *AgentHandler) SyncDeepAssessmentProjectLedger(c *gin.Context) {
	if h == nil || h.deepAssessments == nil || h.deepAssessments.Store == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "deep assessment service not enabled"})
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	var req syncDeepAssessmentLedgerRequest
	_ = c.ShouldBindJSON(&req)

	archiveChats := true
	if req.ArchiveConversations != nil {
		archiveChats = *req.ArchiveConversations
	}
	syncLedger := true
	if req.SyncLedger != nil {
		syncLedger = *req.SyncLedger
	}

	task, err := h.deepAssessments.Store.Get(id)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	live := h.deepAssessments.Live(id)
	if live.Active || live.Workers > 0 || deepassessment.Active(task.Status) {
		c.JSON(http.StatusConflict, gin.H{"error": "wait for or pause the deep assessment's execution wrap-up before syncing the ledger and archiving step sessions"})
		return
	}
	for _, st := range task.Steps {
		switch st.Status {
		case "running", "pausing", "uncertain", "cleanup_unconfirmed":
			c.JSON(http.StatusConflict, gin.H{"error": "step sessions are running or pending cleanup checks; resolve them before archiving"})
			return
		}
	}

	session, hasSession := security.CurrentSession(c)
	projectID := strings.TrimSpace(task.ProjectID)
	if syncLedger && projectID != "" {
		if hasSession && (!security.SessionHasPermission(c, "project:write") ||
			!h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", projectID)) {
			c.JSON(http.StatusForbidden, gin.H{"error": "missing the bound project's write permission (project:write)"})
			return
		}
	}
	if archiveChats && hasSession && !security.SessionHasPermission(c, "chat:write") {
		c.JSON(http.StatusForbidden, gin.H{"error": "archiving step sessions requires conversation write permission (chat:write)"})
		return
	}

	stepConvMap := map[string]string{}
	var stepConversations []string
	seenConv := map[string]bool{}
	addConv := func(stepID, cid string) {
		cid = strings.TrimSpace(cid)
		if cid == "" {
			return
		}
		if stepID != "" && stepConvMap[stepID] == "" {
			stepConvMap[stepID] = cid
		}
		if seenConv[cid] {
			return
		}
		if archiveChats && hasSession && !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("chat:write"), "conversation", cid) {
			return
		}
		if archiveChats && h.tasks != nil && h.tasks.GetTask(cid) != nil {
			return
		}
		seenConv[cid] = true
		stepConversations = append(stepConversations, cid)
	}
	for _, st := range task.Steps {
		addConv(st.ID, st.ConversationID)
		for _, histCID := range st.Conversations {
			addConv(st.ID, histCID)
		}
	}
	if sessRows, qErr := h.db.Query(`SELECT step_id, conversation_id FROM deep_assessment_sessions WHERE task_id = ?`, task.ID); qErr == nil {
		for sessRows.Next() {
			var sid, cid string
			if sessRows.Scan(&sid, &cid) == nil {
				addConv(sid, cid)
			}
		}
		_ = sessRows.Close()
	}

	var covEntries []project.AssessmentCoverageEntry
	var closedHyps []project.AssessmentClosedHypothesis
	if syncLedger && projectID != "" {
		covLedger, covErr := h.deepAssessments.Store.Coverage(task.ID)
		if covErr != nil {
			deepAssessmentError(c, covErr)
			return
		}
		for _, rec := range covLedger.Records {
			switch rec.Outcome {
			case "no_issue_found", "ruled_out", "not_applicable":
			default:
				continue
			}
			execID := ""
			if strings.TrimSpace(rec.Evidence) != "" {
				_ = h.db.QueryRow(
					`SELECT execution_id FROM deep_assessment_calls WHERE task_id = ? AND id = ? AND status = 'completed' AND execution_id <> ''`,
					task.ID, strings.TrimSpace(rec.Evidence),
				).Scan(&execID)
			}
			covEntries = append(covEntries, project.AssessmentCoverageEntry{
				Surface:        rec.Surface,
				RiskArea:       rec.RiskArea,
				Outcome:        rec.Outcome,
				Reason:         rec.Reason,
				ExecutionID:    execID,
				StepID:         rec.StepID,
				ConversationID: stepConvMap[rec.StepID],
				UpdatedAt:      rec.UpdatedAt,
			})
		}

		hypRows, hypErr := h.db.Query(`
			SELECT id, title, COALESCE(source, '{}')
			FROM deep_assessment_nodes
			WHERE task_id = ? AND kind = 'hypothesis' AND state = 'closed'
			ORDER BY updated_at DESC, id ASC
			LIMIT 40
		`, task.ID)
		if hypErr == nil {
			for hypRows.Next() {
				var hid, title, srcRaw string
				if hypRows.Scan(&hid, &title, &srcRaw) != nil {
					continue
				}
				var meta struct {
					Direction   string `json:"direction"`
					CloseReason string `json:"close_reason"`
				}
				_ = json.Unmarshal([]byte(srcRaw), &meta)
				closedHyps = append(closedHyps, project.AssessmentClosedHypothesis{
					ID:          hid,
					Hypothesis:  title,
					Direction:   meta.Direction,
					CloseReason: meta.CloseReason,
				})
			}
			_ = hypRows.Close()
		}
	}

	targetProjectForSync := ""
	if syncLedger {
		targetProjectForSync = projectID
	}
	res, err := project.SyncAssessmentLedgerAndArchiveChats(h.db, project.AssessmentCoverageSyncInput{
		AssessmentID:      task.ID,
		AssessmentName:    task.Name,
		ProjectID:         targetProjectForSync,
		StepConversations: stepConversations,
		Coverage:          covEntries,
		ClosedHypotheses:  closedHyps,
		ArchiveChats:      archiveChats,
	})
	if err != nil {
		if err == project.ErrProjectArchivedForLedger {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		deepAssessmentError(c, err)
		return
	}

	if h.audit != nil {
		h.audit.RecordOK(c, "task", "deep_assessment_sync_ledger", "sync the deep assessment ledger and archive step sessions", "deep_assessment", task.ID, map[string]any{
			"project_id":             projectID,
			"facts_created":          res.FactsCreated,
			"facts_updated":          res.FactsUpdated,
			"conversations_archived": res.ConversationsArchived,
		})
	}
	c.JSON(http.StatusOK, res)
}

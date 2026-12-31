package handler

import (
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/agentfinalizer"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/multiagent"

	"go.uber.org/zap"
)

func TestUnfinishedPlanPreservesDraftAndStepDetails(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "chat.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conversation, err := db.CreateConversation("Draft notes", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	message, err := db.AddMessage(conversation.ID, "assistant", "处理medium...", nil)
	if err != nil {
		t.Fatal(err)
	}
	const draft = "这yes已整理的 **笔记初稿**。"
	result := &multiagent.RunResult{
		Response:                draft,
		RuntimeStatus:           agentfinalizer.StatusBlocked,
		RuntimeCompletionReason: multiagent.ReasonUnfinishedPlan,
		UnfinishedPlanSteps: []multiagent.PlanStep{
			{ID: "1", Subject: "review数字", Status: "in_progress"},
			{ID: "2", Subject: "校对[title]\n和摘要", Status: "pending"},
		},
	}
	h := &AgentHandler{db: db}
	decision := h.finalizeAgentRunForDelivery(conversation.ID, message.ID, "single", result, nil, "")
	if decision.Status != agentfinalizer.StatusBlocked || decision.Finalized || decision.Finalizable || decision.EvidenceVerified {
		t.Fatalf("a draft must not be promoted to a completed result: %+v", decision)
	}
	reply := finalizationBlockedMessage(decision)
	for _, want := range []string{"本轮task未完成", "进行medium · review数字", "pending execution · 校对\\[title\\] 和摘要", "阶段性结果", draft} {
		if !strings.Contains(reply, want) {
			t.Fatalf("reply is missing %q: %q", want, reply)
		}
	}
	if strings.Contains(reply, "agent run status is blocked") {
		t.Fatalf("reply contains a redundant internal status: %q", reply)
	}
	payload := finalizationResponsePayload(decision, nil)
	steps, ok := payload["unfinishedPlanSteps"].([]multiagent.PlanStep)
	if !ok || len(steps) != 2 || steps[1] != result.UnfinishedPlanSteps[1] {
		t.Fatalf("response metadata lost unfinished steps: %+v", payload)
	}
	var saved string
	if err := db.QueryRow("SELECT content FROM messages WHERE id = ?", message.ID).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	if saved != reply {
		t.Fatalf("reloading chat should show the same reply, got %q", saved)
	}
	details, err := db.GetProcessDetails(message.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 1 || details[0].EventType != "finalization_check" ||
		!strings.Contains(details[0].Message, "review数字") || strings.Contains(details[0].Message, draft) {
		t.Fatalf("expected a concise finalization check, got %+v", details)
	}
}

func TestUnfinishedPlanWithoutDraftShowsOnlyNotice(t *testing.T) {
	for _, response := range []string{"", "（Pi session已完成，但未捕获到助手文本output。）"} {
		result := &multiagent.RunResult{
			Response:                response,
			RuntimeStatus:           agentfinalizer.StatusBlocked,
			RuntimeCompletionReason: multiagent.ReasonUnfinishedPlan,
		}
		reply := finalizationBlockedMessage(agentfinalizer.FromRunResult(nil, result, agentfinalizer.Input{}))
		if reply != "本轮task未完成，计划medium仍有pending execution或进行medium的步骤。" {
			t.Fatalf("expected only the notice, got %q", reply)
		}
	}
}

func TestIterationLimitPreservesDraftAndUnfinishedStepsWithoutRawBlockedCheck(t *testing.T) {
	for _, reason := range []string{multiagent.ReasonIterationLimit, multiagent.ReasonPlanningIterationLimit} {
		result := &multiagent.RunResult{
			Response:                "已confirm入口serviceon放 8080 port。",
			RuntimeStatus:           agentfinalizer.StatusBlocked,
			RuntimeCompletionReason: reason,
			UnfinishedPlanSteps: []multiagent.PlanStep{
				{ID: "2", Subject: "verification后台weak password", Status: "in_progress"},
			},
		}
		decision := agentfinalizer.FromRunResult(nil, result, agentfinalizer.Input{})
		if decision.Finalizable || decision.Status != agentfinalizer.StatusBlocked || decision.CompletionReason != reason {
			t.Fatalf("unexpected decision for %s: %+v", reason, decision)
		}
		reply := finalizationBlockedMessage(decision)
		for _, want := range []string{"continue", "进行medium · verification后台weak password", "阶段性结果", "已confirm入口serviceon放 8080 port。"} {
			if !strings.Contains(reply, want) {
				t.Fatalf("reason=%s reply missing %q: %q", reason, want, reply)
			}
		}
		if strings.Contains(reply, "agent run status is blocked") {
			t.Fatalf("reason=%s reply leaked raw internal check: %q", reason, reply)
		}
		checkMsg := finalizationCheckMessage(decision)
		if strings.Contains(checkMsg, "已confirm入口serviceon放 8080 port。") || !strings.Contains(checkMsg, "verification后台weak password") {
			t.Fatalf("reason=%s expected concise check message, got %q", reason, checkMsg)
		}
	}
}

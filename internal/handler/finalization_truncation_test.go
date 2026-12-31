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

func TestFinalizationBlockedMessageKeepsTruncatedText(t *testing.T) {
	decision := agentfinalizer.Decision{
		Status:           agentfinalizer.StatusBlocked,
		CompletionReason: multiagent.ReasonModelOutputTruncated,
		FinalText:        "The first half was already written.",
		MissingChecks:    []string{"agent run status is blocked"},
	}
	got := finalizationBlockedMessage(decision)
	if !strings.Contains(got, "The first half was already written.") || !strings.Contains(got, "\n---\n") || !strings.Contains(got, "content generated above is retained") {
		t.Fatalf("truncated text was discarded: %q", got)
	}
	if strings.TrimSpace(got) == "Model output reached the length limit; this round's reply is incomplete.\nReason: model_output_truncated\nmissing check: agent run status is blocked" {
		t.Fatal("blocked notice replaced the generated text")
	}

	empty := finalizationBlockedMessage(agentfinalizer.Decision{
		Status:           agentfinalizer.StatusBlocked,
		CompletionReason: multiagent.ReasonModelOutputTruncated,
		MissingChecks:    []string{"agent run status is blocked"},
	})
	if strings.Contains(empty, "---") || !strings.HasPrefix(empty, "Model output reached the length limit; this round's reply is incomplete.") {
		t.Fatalf("empty truncation should stay a notice: %q", empty)
	}

	unfinished := finalizationBlockedMessage(agentfinalizer.Decision{
		Status:           agentfinalizer.StatusBlocked,
		CompletionReason: multiagent.ReasonUnfinishedPlan,
		FinalText:        "plan body",
	})
	if !strings.Contains(unfinished, "plan body") || !strings.Contains(unfinished, "incomplete") || strings.Contains(unfinished, "length limit") {
		t.Fatalf("unfinished plan notice changed: %q", unfinished)
	}

	hitl := finalizationBlockedMessage(agentfinalizer.Decision{
		Status:           agentfinalizer.StatusAwaitingHITL,
		CompletionReason: agentfinalizer.ReasonAwaitingHITL,
		FinalText:        "body awaiting approval",
	})
	if strings.Contains(hitl, "body awaiting approval") {
		t.Fatalf("awaiting HITL should keep its status notice: %q", hitl)
	}
}

func TestPersistTruncatedFinalizationKeepsGeneratedText(t *testing.T) {
	logger := zap.NewNop()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "truncation.db"), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conv, err := db.CreateConversation("truncation", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "占位", nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &AgentHandler{db: db, logger: logger}
	decision := agentfinalizer.Decision{
		Status:           agentfinalizer.StatusBlocked,
		CompletionReason: multiagent.ReasonModelOutputTruncated,
		FinalText:        "The first half was already written.",
		MissingChecks:    []string{"agent run status is blocked"},
		Finalizable:      false,
	}
	h.persistFinalizationDecision(conv.ID, msg.ID, "single", nil, "", decision)
	messages, err := db.GetMessages(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	for _, message := range messages {
		if message.ID == msg.ID {
			stored = message.Content
		}
	}
	if !strings.Contains(stored, "The first half was already written.") || !strings.Contains(stored, multiagent.ReasonModelOutputTruncated) {
		t.Fatalf("stored content discarded the partial answer: %q", stored)
	}
}

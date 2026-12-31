package multiagent

import "testing"

func TestIsEmptyResponseResult(t *testing.T) {
	empty := &RunResult{
		Response: "(Pi single-agent session completed but no assistant text was captured. Check process details or logs.) " +
			"（Pi single agentsession已完成，但未捕获到助手文本output。请查看过程详情或日志。）",
	}
	if !IsEmptyResponseResult(empty) {
		t.Fatal("expected empty placeholder response")
	}
	ok := &RunResult{Response: "扫描完成，finding 2 个on放port。"}
	if IsEmptyResponseResult(ok) {
		t.Fatalf("expected real response, got placeholder match")
	}
	if IsEmptyResponseResult(nil) {
		t.Fatal("nil result should be false")
	}
}

func TestHasResumeTrace(t *testing.T) {
	if HasResumeTrace(nil) {
		t.Fatal("nil")
	}
	if HasResumeTrace(&RunResult{LastAgentTraceInput: "[]"}) {
		t.Fatal("enable resume on empty trace")
	}
	if !HasResumeTrace(&RunResult{LastAgentTraceInput: `[{"role":"user","content":"hi"}]`}) {
		t.Fatal("expected resume trace")
	}
}

func TestEmptyResponseContinueMaxAttemptsFromConfig(t *testing.T) {
	if got := EmptyResponseContinueMaxAttemptsFromConfig(nil); got != defaultEmptyResponseContinueMaxAttempts {
		t.Fatalf("default: got %d want %d", got, defaultEmptyResponseContinueMaxAttempts)
	}
}

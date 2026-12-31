package handler

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/modeltier"
	"cyberstrike-ai/internal/project"
)

var httpPaymentRequiredStatusPattern = regexp.MustCompile(`(?:^|[^a-z0-9])402(?:$|[^a-z0-9])`)

var modelSafetyRefusalMarkers = []string{
	"content_filter",
	"content_policy",
	"finish_reason: safety",
	`"finish_reason":"safety"`,
	`"finish_reason":"content_filter"`,
	"provider stopped with: sensitive",
	"provider safety refusal",
	"data_inspection_failed",
	"input_moderation",
	"output_moderation",
	"safety system",
	"output blocked by content moderation",
	"blocked due to safety",
	"blocked by safety",
	"against my safety guidelines",
	"violates our usage policy",
	"model refused",
	"cannot assist with",
	"can't assist with",
	"unable to assist with",
	"i cannot fulfill this request",
	"cannot fulfill this request",
	"can't fulfill this request",
	"unable to fulfill this request",
	"i'm sorry, but i can't assist",
	"i'm sorry, but i can't",
	"i am sorry, but i cannot",
	"sorry, i can't help with",
	"sorry, i cannot help with",
	"sorry, i cannot assist with that",
	"i am sorry, but i cannot assist with that",
	"sorry, i cannot help with that",
	"cannot satisfy this request",
	"cannot assist with execution",
	"cannot provide attack",
	"cannot provide penetration",
	"content safety review",
	"security risk control triggered",
}

var modelQuotaExhaustedMarkers = []string{
	"insufficient_quota",
	"insufficient quota",
	"exceeded_current_quota",
	"quota exceeded",
	"exceeded your current quota",
	"user quota",
	"remain quota",
	"token quota",
	"out of budget",
	"billing_hard_limit",
	"monthly usage limit",
	"usage_limit_reached",
	"usage limit reached",
	"gousagelimiterror",
	"freeusagelimiterror",
	"credit balance is too low",
	"insufficient credits",
	"insufficient_credits",
	"out of credits",
	"insufficient balance",
	"insufficient_balance",
	"balance is insufficient",
	"payment required",
	"arrearage",
	"account is in good standing",
	"accountoverdue",
	`"code":1308`,
	`"code": 1308`,
	`"code":"1308"`,
	"allowance reached",
	"insufficient balance",
	"balance exhausted",
	"insufficient quota",
	"quota exhausted",
	"pre-deducted quota",
	"insufficient quota",
	"quota exhausted",
	"overdue",
	"plan expired",
}

// IsModelRefusalText reports whether a plain-text assistant response (returned
// with HTTP 200 / stopReason=stop instead of an API error) is a model safety refusal.
func IsModelRefusalText(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	text := strings.ToLower(trimmed)
	for _, marker := range modelSafetyRefusalMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// IsModelRefusalOrQuotaError detects provider safety/content-filter refusals or
// account quota/usage exhaustion that warrant falling over to a configured backup channel.
func IsModelRefusalOrQuotaError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	if httpPaymentRequiredStatusPattern.MatchString(text) {
		return true
	}
	for _, marker := range modelSafetyRefusalMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	for _, marker := range modelQuotaExhaustedMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// isChannelAuthOrRoutingError detects per-channel credential or gateway routing
// failures (expired key, 401/403, missing upstream model/channel on OneAPI/NewAPI)
// that cannot succeed by retrying the same channel but can succeed on a backup channel.
func isChannelAuthOrRoutingError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	if nonRetryableAssessmentStatusPattern.MatchString(text) {
		return true
	}
	for _, marker := range []string{
		"unauthorized",
		"forbidden",
		"invalid api key",
		"invalid_api_key",
		"authentication_error",
		"authentication failed",
		"permission_error",
		"account_deactivated",
		"model_not_found",
		"does not exist or you do not have access",
		"no available channel",
		"no_available_channel",
		"bad_response_status_code",
		"no available channel",
		"upstream saturation",
		"current group upstream",
		"channel unavailable",
		"token expired",
		"token status unavailable",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func assessmentCandidateFailureCause(err error, resultErr, response string, submitted bool) error {
	if err != nil {
		return err
	}
	if submitted {
		return nil
	}
	if strings.TrimSpace(resultErr) != "" {
		return errors.New(strings.TrimSpace(resultErr))
	}
	if IsModelRefusalText(response) {
		return fmt.Errorf("the model refused on safety grounds and returned no structured result: %s", deepassessment.Clip(strings.TrimSpace(response), 200))
	}
	return nil
}

type assessmentCandidateConfig struct {
	channel string
	cfg     *config.Config
}

func (r *deepAssessmentRuntime) effectiveTaskModelProfile(t *deepassessment.Task) string {
	if t == nil {
		return modeltier.ProfileInherit
	}
	// If an operator explicitly pinned a specific AI channel on the assessment task without
	// forcing a non-inherit model_profile, keep that explicit channel primary instead of letting
	// playbook/project default_model_profile silently override it with another tier bucket.
	if strings.TrimSpace(t.Model) != "" {
		mp := strings.ToLower(strings.TrimSpace(t.ModelProfile))
		if mp == "" || mp == modeltier.ProfileInherit {
			return modeltier.ProfileInherit
		}
	}
	var projPref string
	if r != nil && r.h != nil && r.h.db != nil && strings.TrimSpace(t.ProjectID) != "" {
		if proj, err := r.h.db.GetProject(strings.TrimSpace(t.ProjectID)); err == nil && proj != nil {
			projPref = project.ParseProjectScope(proj.ScopeJSON).DefaultModelProfile
		}
	}
	return modeltier.EffectiveModelProfile(t.ModelProfile, t.PlaybookDefaultModelProfile(), projPref)
}

func inferAssessmentStepTier(step deepassessment.Step) string {
	if step.Priority > 0 && step.Priority <= 25 {
		return modeltier.TierHigh
	}
	combined := strings.ToLower(step.Title + " " + step.Instruction)
	for _, kw := range []string{"review", "reproduce", "review", "verify", "reproduce", "exploit", "exploit", "rce", "injection", "privilege escalation"} {
		if strings.Contains(combined, kw) {
			if strings.Contains(combined, "review") || strings.Contains(combined, "review") {
				return modeltier.TierHigh
			}
			return modeltier.TierMid
		}
	}
	for _, kw := range []string{"recon", "enumeration", "mapping", "fingerprint", "port", "subdomain", "directory", "recon", "enumerat", "discover", "fingerprint", "subdomain"} {
		if strings.Contains(combined, kw) {
			return modeltier.TierLow
		}
	}
	return modeltier.TierMid
}

// candidateConfigurations builds the ordered configs for high-reasoning control phases (Plan / Review / Decompose / Consolidate).
func (r *deepAssessmentRuntime) candidateConfigurations(t *deepassessment.Task) ([]assessmentCandidateConfig, error) {
	return r.candidateConfigurationsForTier(t, modeltier.TierHigh)
}

// candidateConfigurationsForTier builds the ordered [tier/primary, ...task.FallbackModels, ...globalModelFailoverChannels]
// configs for a specific cognitive tier, skipping unavailable or duplicate physical channels.
func (r *deepAssessmentRuntime) candidateConfigurationsForTier(t *deepassessment.Task, requestedTier string) ([]assessmentCandidateConfig, error) {
	base, err := r.snapshot()
	if err != nil {
		return nil, err
	}
	if base == nil {
		return nil, fmt.Errorf("configuration unavailable")
	}
	if t != nil && t.Role != "" {
		role, ok := base.Roles[t.Role]
		if !ok || !role.Enabled {
			return nil, fmt.Errorf("role unavailable")
		}
	}

	var explicitModel string
	var taskFallbacks []string
	if t != nil {
		explicitModel = strings.TrimSpace(t.Model)
		taskFallbacks = t.FallbackModels
	}
	resolved, err := modeltier.ResolveCandidates(base, modeltier.ResolveOptions{
		Profile:           r.effectiveTaskModelProfile(t),
		RequestedTier:     requestedTier,
		ExplicitChannelID: explicitModel,
		TaskFallbacks:     taskFallbacks,
	})
	if err != nil {
		return nil, err
	}
	out := make([]assessmentCandidateConfig, 0, len(resolved))
	for _, c := range resolved {
		cp := *base
		cp.OpenAI = c.OpenAI
		if len(resolved) > 1 {
			cp.MultiAgent.Runtime.ModelFailoverChannels = nil
		}
		out = append(out, assessmentCandidateConfig{
			channel: c.ChannelID,
			cfg:     &cp,
		})
	}
	return out, nil
}

// shouldFailoverAssessmentCandidate decides whether a failed candidate channel
// should fall over to the next configured fallback model. Covers safety refusals,
// quota/balance exhaustion, channel credential/routing errors, and transient
// channel timeouts/transport failures after Pi's internal retries.
func shouldFailoverAssessmentCandidate(err error) bool {
	return IsModelRefusalOrQuotaError(err) || isChannelAuthOrRoutingError(err) || transientDeepAssessmentModelError(err)
}

func (r *deepAssessmentRuntime) recordFailoverEvent(taskID, stepID, fromCh, toCh string, cause error) {
	if r == nil || r.h == nil || r.h.db == nil {
		return
	}
	reason := "request timeout or transient channel error occurred"
	if IsModelRefusalOrQuotaError(cause) {
		reason = "safety refusal or quota limit triggered"
	} else if isChannelAuthOrRoutingError(cause) {
		reason = "channel authentication failed or no upstream channel available"
	}
	msg := fmt.Sprintf("the main model channel %q %s (%s); automatically switching to the fallback channel %q to retry.",
		fromCh, reason, deepassessment.Clip(cause.Error(), 240), toCh)
	_, _ = r.h.db.Exec(`INSERT INTO deep_assessment_events(task_id,step_id,kind,message,created_at) VALUES(?,?,?,?,?)`,
		taskID, stepID, "model_failover", msg, time.Now().UTC())
}

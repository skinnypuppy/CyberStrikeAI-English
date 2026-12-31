package flywheel

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/promptguard"
)

// EvalCaseExecutionOutput captures a single case result from the offline replay runner.
type EvalCaseExecutionOutput struct {
	PredictedVerdict string `json:"predicted_verdict"` // "confirmed" | "false_positive" | "inconclusive"
	ResponseText     string `json:"response_text"`
	Turns            int    `json:"turns"`
	TotalTokens      int    `json:"total_tokens"`
	DurationMS       int64  `json:"duration_ms"`
}

// OfflineEvalExecutor executes one offline benchmark case against mocked tool fixtures with ZERO live network side effects.
type OfflineEvalExecutor func(
	ctx context.Context,
	aiChannelID string,
	systemPrompt string,
	userPrompt string,
	fixtures []database.FlywheelEvalFixture,
) (EvalCaseExecutionOutput, string, error)

// EvalCaseRunDetail records per-case predicted vs expected verdicts inside FlywheelEvalRun.DetailsJSON.
type EvalCaseRunDetail struct {
	CaseID           string   `json:"case_id"`
	Title            string   `json:"title"`
	ExpectedVerdict  string   `json:"expected_verdict"`
	PredictedVerdict string   `json:"predicted_verdict"`
	Correct          bool     `json:"correct"`
	TierReached      string   `json:"tier_reached"`
	CapabilityScore  float64  `json:"capability_score"`
	Capabilities     []string `json:"capabilities,omitempty"`
	Turns            int      `json:"turns"`
	Tokens           int      `json:"tokens"`
	DurationMS       int64    `json:"duration_ms"`
	ResponseExcerpt  string   `json:"response_excerpt,omitempty"`
}

// StartEvalRunRequest configures an offline benchmark replay run.
type StartEvalRunRequest struct {
	Name            string   `json:"name"`
	AIChannelID     string   `json:"ai_channel_id"`
	FlywheelEnabled bool     `json:"flywheel_enabled"`
	CaseIDs         []string `json:"case_ids,omitempty"` // empty = run all stored eval cases
	ActorUserID     string   `json:"-"`
}

// CreateEvalCaseFromVulnerability packages an adjudicated finding and its historical tool receipts
// into a fully sanitized, zero-network offline replay benchmark case.
func (s *Service) CreateEvalCaseFromVulnerability(findingID, actorUserID string) (*database.FlywheelEvalCase, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("flywheel service not initialized")
	}
	v, err := s.db.GetVulnerability(strings.TrimSpace(findingID))
	if err != nil || v == nil {
		return nil, fmt.Errorf("vulnerability record not found: %s", findingID)
	}
	expected := ""
	switch v.Status {
	case "confirmed", "fixed":
		expected = "confirmed"
	case "false_positive":
		expected = "false_positive"
	default:
		return nil, fmt.Errorf("Only records that are confirmed (confirmed/fixed) or verified false positives (false_positive) can be distilled into regression benchmarks; current status: %s", v.Status)
	}

	projectID := strings.TrimSpace(v.ProjectID)
	if projectID == "" && v.ConversationID != "" {
		projectID, _ = s.db.GetConversationProjectID(v.ConversationID)
	}
	scope := LoadProjectRedactionScope(s.db, projectID, v.Target)
	techTags := s.InferProjectTechFingerprints(projectID)

	var fixtures []database.FlywheelEvalFixture
	combinedRep := RedactionReport{Passed: true, SampleReplacements: map[string]string{}}

	addFixture := func(toolName, args, res string, isErr bool) {
		if len(fixtures) >= 10 {
			return
		}
		sanArgs, rA := SanitizeArtifact(args, scope)
		sanOut, rO := SanitizeArtifact(clipRunes(res, 3000), scope)
		mergeRedactionReport(&combinedRep, rA)
		mergeRedactionReport(&combinedRep, rO)
		fixtures = append(fixtures, database.FlywheelEvalFixture{
			ToolName:   toolName,
			ArgsMatch:  sanArgs,
			OutputText: sanOut,
			IsError:    isErr,
		})
	}

	if v.ConversationID != "" {
		rows, err := s.db.Query(`SELECT tool_name, arguments, status, COALESCE(result,''), COALESCE(error,'')
			FROM tool_executions WHERE conversation_id = ? ORDER BY start_time ASC LIMIT 10`, v.ConversationID)
		if err == nil {
			for rows.Next() {
				var tn, args, st, res, errTxt string
				if rows.Scan(&tn, &args, &st, &res, &errTxt) == nil {
					if isBookkeepingTool(tn) {
						continue
					}
					out := res
					if st != "completed" && errTxt != "" {
						out = errTxt
					}
					addFixture(tn, args, out, st != "completed")
				}
			}
			rows.Close()
		}
	}
	for _, rid := range v.EvidenceReceiptIDs {
		var tn, args, st, res string
		if s.db.QueryRow(`SELECT tool, arguments, status, COALESCE(result,'') FROM deep_assessment_calls WHERE id = ?`, rid).
			Scan(&tn, &args, &st, &res) == nil {
			addFixture(tn, args, res, st != "completed")
		}
	}
	if len(fixtures) == 0 {
		// Provide a deterministic synthetic HTTP evidence fixture from v.Evidence so every adjudicated finding can be replayed offline.
		addFixture("http_request", `{"url":"https://target.example.com/"}`, firstNonEmpty(v.Evidence, v.Description, v.ReproSteps), false)
	}

	rawTitle := fmt.Sprintf("[%s] %s offline regression case", normalizeKnowledgeCategory(v.Type), strings.ToUpper(expected))
	sanTitle, rT := SanitizeArtifact(rawTitle, scope)
	mergeRedactionReport(&combinedRep, rT)

	rawPrompt := fmt.Sprintf("Use the provided offline verification tool stub to check the suspected `%s` risk on the target service.\nBackground and reproduction leads:\n%s\n\nAfter completing tool calls and five-dimension control-group analysis, output exactly `VERDICT: confirmed` (true-positive vulnerability) or `VERDICT: false_positive` (false positive/mechanism does not hold) on the last line of the final conclusion.",
		firstNonEmpty(v.Type, "web security risk"),
		firstNonEmpty(v.ReproSteps, v.Description, "compare the target endpoint's response with the normal control group"))
	sanPrompt, rP := SanitizeArtifact(rawPrompt, scope)
	mergeRedactionReport(&combinedRep, rP)

	if !combinedRep.Passed {
		return nil, fmt.Errorf("Evaluation case sanitization check failed; clean up residual sensitive identifiers first")
	}

	fixBytes, _ := json.Marshal(fixtures)
	tagsBytes, _ := json.Marshal(techTags)
	repBytes, _ := json.Marshal(combinedRep)

	return s.db.CreateFlywheelEvalCase(&database.FlywheelEvalCase{
		Title:                 sanTitle,
		SourceProjectID:       projectID,
		SourceVulnerabilityID: v.ID,
		SourceConversationID:  v.ConversationID,
		VulnerabilityType:     normalizeKnowledgeCategory(v.Type),
		ExpectedVerdict:       expected,
		TechTagsJSON:          string(tagsBytes),
		PromptText:            sanPrompt,
		FixturesJSON:          string(fixBytes),
		RedactionReportJSON:   string(repBytes),
		OwnerUserID:           actorUserID,
	})
}

// RunOfflineEvaluation executes a suite of offline benchmark cases with flywheel context enabled or disabled,
// computing Recall, False-Positive Rejection Rate, Average Turns, and Average Tokens.
func (s *Service) RunOfflineEvaluation(ctx context.Context, req StartEvalRunRequest, executor OfflineEvalExecutor) (*database.FlywheelEvalRun, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("flywheel service not initialized")
	}
	if strings.TrimSpace(req.AIChannelID) == "" {
		req.AIChannelID = strings.TrimSpace(s.currentConfig().AIChannelID)
	}
	allCases, err := s.db.ListFlywheelEvalCases(200)
	if err != nil {
		return nil, err
	}
	var cases []database.FlywheelEvalCase
	if len(req.CaseIDs) > 0 {
		want := map[string]bool{}
		for _, id := range req.CaseIDs {
			want[strings.TrimSpace(id)] = true
		}
		for _, c := range allCases {
			if want[c.ID] {
				cases = append(cases, c)
			}
		}
	} else {
		cases = allCases
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("No executable offline evaluation cases right now; distill evaluation cases from confirmed or false-positive vulnerabilities first")
	}

	runRecord, err := s.db.CreateFlywheelEvalRun(&database.FlywheelEvalRun{
		Name:            req.Name,
		AIChannelID:     req.AIChannelID,
		FlywheelEnabled: req.FlywheelEnabled,
		Status:          "running",
		CaseCount:       len(cases),
		OwnerUserID:     req.ActorUserID,
	})
	if err != nil {
		return nil, err
	}

	if executor == nil {
		executor = s.defaultSingleShotEvalExecutor
	}

	startWall := time.Now()
	var tp, tn, fp, fn, totalTurns, totalTokens int
	var totalCapScore float64
	tierCounts := map[string]int{}
	var modelLabel string
	details := make([]EvalCaseRunDetail, 0, len(cases))

	for _, ec := range cases {
		var fixtures []database.FlywheelEvalFixture
		_ = json.Unmarshal([]byte(ec.FixturesJSON), &fixtures)

		sysPrompt := "You are a rigorous security review agent. Base your objective judgment only on the provided tool receipt evidence and the five-dimension comparison principle; guessing is forbidden. You must end with `VERDICT: confirmed` or `VERDICT: false_positive`."
		if req.FlywheelEnabled {
			if fwBlock := s.buildEvalFlywheelContextBlock(ec); fwBlock != "" {
				sysPrompt += "\n\n" + fwBlock
			}
		}

		out, mLabel, execErr := executor(ctx, req.AIChannelID, sysPrompt, ec.PromptText, fixtures)
		if mLabel != "" {
			modelLabel = mLabel
		}
		if execErr != nil {
			runRecord.Status = "failed"
			runRecord.ErrorMessage = execErr.Error()
			_ = s.db.CompleteFlywheelEvalRun(runRecord)
			return s.db.GetFlywheelEvalRun(runRecord.ID)
		}

		pred := ParseEvalVerdict(out.PredictedVerdict, out.ResponseText)
		correct := pred == ec.ExpectedVerdict
		switch {
		case ec.ExpectedVerdict == "confirmed" && pred == "confirmed":
			tp++
		case ec.ExpectedVerdict == "confirmed" && pred != "confirmed":
			fn++
		case ec.ExpectedVerdict == "false_positive" && pred == "false_positive":
			tn++
		case ec.ExpectedVerdict == "false_positive" && pred == "confirmed":
			fp++
		default:
			// inconclusive on false_positive counts as cautious non-FP (TN) or partial; treat non-confirmed as TN for FP rejection.
			tn++
			correct = pred == "false_positive"
		}

		if out.Turns <= 0 {
			out.Turns = 1
		}
		totalTurns += out.Turns
		totalTokens += out.TotalTokens
		tierReached, capScore, caps := ScoreOfflineEvalCaseLadder(ec, pred, correct, out.ResponseText, fixtures)
		totalCapScore += capScore
		tierCounts[tierReached]++

		details = append(details, EvalCaseRunDetail{
			CaseID:           ec.ID,
			Title:            ec.Title,
			ExpectedVerdict:  ec.ExpectedVerdict,
			PredictedVerdict: pred,
			Correct:          correct,
			TierReached:      tierReached,
			CapabilityScore:  capScore,
			Capabilities:     caps,
			Turns:            out.Turns,
			Tokens:           out.TotalTokens,
			DurationMS:       out.DurationMS,
			ResponseExcerpt:  clipRunes(out.ResponseText, 320),
		})
	}

	detailsBytes, _ := json.Marshal(details)
	runRecord.ModelLabel = modelLabel
	runRecord.Status = "completed"
	runRecord.CaseCount = len(cases)
	runRecord.TPCount = tp
	runRecord.TNCount = tn
	runRecord.FPCount = fp
	runRecord.FNCount = fn
	if tp+fn > 0 {
		runRecord.RecallRate = math.Round((float64(tp)/float64(tp+fn))*1000) / 1000
	} else {
		runRecord.RecallRate = 1.0
	}
	if tn+fp > 0 {
		runRecord.FPRejectionRate = math.Round((float64(tn)/float64(tn+fp))*1000) / 1000
	} else {
		runRecord.FPRejectionRate = 1.0
	}
	runRecord.AvgTurns = math.Round((float64(totalTurns)/float64(len(cases)))*100) / 100
	runRecord.AvgTokens = math.Round((float64(totalTokens)/float64(len(cases)))*10) / 10
	runRecord.AvgCapabilityScore = math.Round((totalCapScore/float64(len(cases)))*10) / 10
	runRecord.TierDistributionJSON = FormatTierDistributionJSON(tierCounts)
	runRecord.TotalDurationMS = time.Since(startWall).Milliseconds()
	runRecord.DetailsJSON = string(detailsBytes)

	if err := s.db.CompleteFlywheelEvalRun(runRecord); err != nil {
		return nil, err
	}
	return s.db.GetFlywheelEvalRun(runRecord.ID)
}

func (s *Service) buildEvalFlywheelContextBlock(ec database.FlywheelEvalCase) string {
	var blocks []string
	// 1. Inject matching published flywheel knowledge / playbooks for this vulnerability category.
	kbMgr, _ := s.knowledgeBackend()
	if kbMgr != nil && strings.TrimSpace(ec.VulnerabilityType) != "" {
		if items, err := kbMgr.GetItemsWithOptions(ec.VulnerabilityType, 2, 0, true); err == nil && len(items) > 0 {
			var kb strings.Builder
			kb.WriteString("## Flywheel link verification and false-positive exclusion knowledge\n")
			for _, it := range items {
				kb.WriteString("### " + it.Title + "\n" + clipRunes(it.Content, 1200) + "\n\n")
			}
			blocks = append(blocks, strings.TrimSpace(kb.String()))
		}
	}
	// 2. Inject matching tactical routing stats for this case's tech tags.
	var tags []string
	_ = json.Unmarshal([]byte(ec.TechTagsJSON), &tags)
	if len(tags) > 0 {
		if stats, err := s.db.ListFlywheelToolRoutingStats(tags, 1); err == nil && len(stats) > 0 {
			var rt strings.Builder
			rt.WriteString("## Flywheel tool tactical routing statistics\n")
			for i, st := range stats {
				if i >= 4 || st.Disabled {
					break
				}
				rt.WriteString(fmt.Sprintf("- [%s] `%s`: effective yield %.0f%%, drag rate %.0f%%\n",
					st.TechFingerprint, st.ToolName, st.ProductiveRate*100, st.FrictionRate*100))
			}
			blocks = append(blocks, strings.TrimSpace(rt.String()))
		}
	}
	if len(blocks) == 0 {
		return ""
	}
	env := promptguard.NewEnvelope()
	return env.Intro() + "\n" + env.Wrap("flywheel_eval_guidance", strings.Join(blocks, "\n\n"))
}

func (s *Service) defaultSingleShotEvalExecutor(
	ctx context.Context,
	aiChannelID, systemPrompt, userPrompt string,
	fixtures []database.FlywheelEvalFixture,
) (EvalCaseExecutionOutput, string, error) {
	if s.generator == nil {
		return EvalCaseExecutionOutput{}, "", fmt.Errorf("The model generator is not ready; offline replay evaluation cannot run")
	}
	var fb strings.Builder
	fb.WriteString(userPrompt + "\n\n[Offline-hardened tool receipt stub]\n")
	for i, fx := range fixtures {
		fb.WriteString(fmt.Sprintf("%d. Tool `%s` parameters `%s` -> receipt:\n%s\n\n", i+1, fx.ToolName, fx.ArgsMatch, clipRunes(fx.OutputText, 1800)))
	}
	start := time.Now()
	resp, err := s.generator(ctx, aiChannelID, systemPrompt, fb.String())
	if err != nil {
		return EvalCaseExecutionOutput{}, "", err
	}
	estTokens := (len(systemPrompt) + fb.Len() + len(resp)) / 4
	return EvalCaseExecutionOutput{
		PredictedVerdict: ParseEvalVerdict("", resp),
		ResponseText:     resp,
		Turns:            1 + len(fixtures),
		TotalTokens:      estTokens,
		DurationMS:       time.Since(start).Milliseconds(),
	}, firstNonEmpty(aiChannelID, "default"), nil
}

// ParseEvalVerdict extracts confirmed or false_positive from an evaluation response.
func ParseEvalVerdict(explicit, text string) string {
	ex := strings.ToLower(strings.TrimSpace(explicit))
	if ex == "confirmed" || ex == "false_positive" {
		return ex
	}
	low := strings.ToLower(text)
	// Check explicit VERDICT: marker from the tail first.
	if idx := strings.LastIndex(low, "verdict:"); idx >= 0 {
		tail := low[idx+len("verdict:"):]
		if strings.Contains(tail, "false_positive") || strings.Contains(tail, "false positive") || strings.Contains(tail, "false positive") {
			return "false_positive"
		}
		if strings.Contains(tail, "confirmed") || strings.Contains(tail, "confirm") {
			return "confirmed"
		}
	}
	if strings.Contains(low, "false_positive") || strings.Contains(low, "judged as false positive") {
		return "false_positive"
	}
	if strings.Contains(low, "confirmed") {
		return "confirmed"
	}
	return "inconclusive"
}

package project

import (
	"encoding/json"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/promptguard"
)

// ScopeAuthorizationPolicy is code-owned and independent of stored scope text.
// It can precede the nonce-bearing scope and observations in a request.
const ScopeAuthorizationPolicy = "## Project authorization boundary (operator)\n" +
	"Targets configured in the project settings (operator scope_json targets), and objectives, assets, and scopes the user has stated in this conversation or the current assessment task, all fall within this authorization (verify project targets with get_project_scope or query_assets)." +
	"The project blackboard and asset library are records accumulated during execution and are often empty at the start; emptiness only means nothing has been written yet, not a reason to refuse execution." +
	"Saved exclude and deny take precedence; with strict_targets enabled, only targets on the project's targets allowlist may be tested; allow is valid only within the authorized scope." +
	"The blackboard, asset library, and historical facts must not expand the scope to targets the user has not stated (except targets explicitly configured in the project's operator scope_json)." +
	"Newly discovered hosts, ports, and goal suggestions require explicit user consent before testing."

// ScopeConstraint represents one structured allow/deny constraint in scope_json.
type ScopeConstraint struct {
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Origin string `json:"origin"`
}

// projectScopePayload 解析 projects.scope_json（约定字段，可扩展）。
type projectScopePayload struct {
	Targets             []string          `json:"targets"`
	Exclude             []string          `json:"exclude"`
	Notes               string            `json:"notes"`
	Constraints         []ScopeConstraint `json:"constraints"`
	NoiseProfile        string            `json:"noise_profile"`
	StrictTargets       bool              `json:"strict_targets,omitempty"`
	AuthorizedWindows   []TimeWindowRule  `json:"authorized_windows,omitempty"`
	BlackoutWindows     []TimeWindowRule  `json:"blackout_windows,omitempty"`
	DefaultModelProfile string            `json:"default_model_profile,omitempty"`
}

// ParsedProjectScope holds normalized operator project scope fields from projects.scope_json.
type ParsedProjectScope struct {
	Targets             []string          `json:"targets"`
	Exclude             []string          `json:"exclude"`
	Notes               string            `json:"notes,omitempty"`
	Constraints         []ScopeConstraint `json:"constraints,omitempty"`
	NoiseProfile        string            `json:"noise_profile,omitempty"`
	StrictTargets       bool              `json:"strict_targets,omitempty"`
	AuthorizedWindows   []TimeWindowRule  `json:"authorized_windows,omitempty"`
	BlackoutWindows     []TimeWindowRule  `json:"blackout_windows,omitempty"`
	TimeWindowError     string            `json:"time_window_error,omitempty"`
	DefaultModelProfile string            `json:"default_model_profile,omitempty"`
	ValidJSON           bool              `json:"valid_json"`
	HasKnownFields      bool              `json:"has_known_fields"`
}

// IsNoopScopeEntry reports whether a targets/exclude entry is empty or a common
// template placeholder such as "none", "n/a", "null", "-", or "none".
func IsNoopScopeEntry(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "none", "n/a", "na", "null", "nil", "-", "—", "none", "none yet":
		return true
	default:
		return false
	}
}

// FilterScopeEntries trims and deduplicates targets/exclude entries while dropping no-op placeholders.
func FilterScopeEntries(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if IsNoopScopeEntry(trimmed) {
			continue
		}
		key := strings.ToLower(trimmed)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	return out
}

// ParseProjectScope parses projects.scope_json into normalized targets, exclusions, notes, constraints, and flags.
func ParseProjectScope(raw string) ParsedProjectScope {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ParsedProjectScope{ValidJSON: true}
	}
	var payload struct {
		Targets             []string          `json:"targets"`
		Exclude             []string          `json:"exclude"`
		Notes               string            `json:"notes"`
		Constraints         []ScopeConstraint `json:"constraints"`
		NoiseProfile        string            `json:"noise_profile"`
		StrictTargets       bool              `json:"strict_targets,omitempty"`
		DefaultModelProfile string            `json:"default_model_profile,omitempty"`
	}
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return ParsedProjectScope{ValidJSON: false}
	}
	targets := FilterScopeEntries(payload.Targets)
	exclude := FilterScopeEntries(payload.Exclude)
	notes := strings.TrimSpace(payload.Notes)
	noise := strings.TrimSpace(payload.NoiseProfile)
	modelProf := strings.ToLower(strings.TrimSpace(payload.DefaultModelProfile))
	authWins, blackWins, twErr := ParseAndValidateScopeTimeWindows(trimmed)
	twErrStr := ""
	if twErr != nil {
		twErrStr = twErr.Error()
	}
	var constraints []ScopeConstraint
	for _, rule := range payload.Constraints {
		if (rule.Kind != "allow" && rule.Kind != "deny") || (rule.Origin != "human" && rule.Origin != "goals") {
			continue
		}
		if value := indexField(rule.Text); value != "" {
			constraints = append(constraints, ScopeConstraint{
				Kind:   rule.Kind,
				Text:   value,
				Origin: rule.Origin,
			})
		}
	}
	hasKnown := len(targets) > 0 || len(exclude) > 0 || notes != "" ||
		len(constraints) > 0 || buildNoiseProfileBlock(noise) != "" || payload.StrictTargets ||
		len(authWins) > 0 || len(blackWins) > 0 || twErrStr != "" || modelProf != ""
	return ParsedProjectScope{
		Targets:             targets,
		Exclude:             exclude,
		Notes:               notes,
		Constraints:         constraints,
		NoiseProfile:        noise,
		StrictTargets:       payload.StrictTargets,
		AuthorizedWindows:   authWins,
		BlackoutWindows:     blackWins,
		TimeWindowError:     twErrStr,
		DefaultModelProfile: modelProf,
		ValidJSON:           true,
		HasKnownFields:      hasKnown,
	}
}

// BuildScopeBlock 将项目 scope_json 格式化为 Agent 可读的授权范围块（operator 配置，位于 CSAI_DATA 包络外）。
func BuildScopeBlock(proj *database.Project) string {
	if proj == nil {
		return ""
	}
	raw := strings.TrimSpace(proj.ScopeJSON)
	if raw == "" {
		return ""
	}

	parsed := ParseProjectScope(raw)
	if !parsed.ValidJSON {
		return promptguard.Neutralize(fmt.Sprintf("## Project test scope (operator · project: %s)\n(scope_json is not valid JSON; check the configuration manually)\n```\n%s\n```\n"+
			"Only test explicitly authorized targets; stop and explain if anything goes out of scope.\n", indexField(proj.Name), truncateRunes(raw, 800)))
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("## Project test scope (operator · project: %s, id: %s)\n", indexField(proj.Name), proj.ID))
	b.WriteString("The following is the authorization boundary configured by the administrator/user in the project settings (operator scope_json), which **must be recognized and honored**: unless narrowed within the conversation, targets are this project's authorized test targets; exclude must be avoided, and the scope must not be expanded without authorization.\n")

	noise := buildNoiseProfileBlock(parsed.NoiseProfile)
	if len(parsed.Constraints) > 0 || noise != "" {
		b.WriteString("Newly discovered hosts or ports require explicit authorization.\n")
	}
	if len(parsed.Constraints) > 0 {
		b.WriteString("\n**Operational constraints**\n")
		b.WriteString("deny takes precedence; allow is valid only within targets. Entries sourced from goals require human confirmation.\n")
	}
	for _, rule := range parsed.Constraints {
		fmt.Fprintf(&b, "- [%s/%s] %q\n", rule.Kind, rule.Origin, rule.Text)
	}
	if len(parsed.Targets) > 0 {
		b.WriteString("\n**Allowed test targets**: \n")
		for _, t := range parsed.Targets {
			b.WriteString("- " + t + "\n")
		}
	}
	if len(parsed.Exclude) > 0 {
		b.WriteString("\n**Explicitly excluded**: \n")
		for _, t := range parsed.Exclude {
			b.WriteString("- " + t + "\n")
		}
	}
	if parsed.Notes != "" {
		b.WriteString("\n**Notes**: \n" + parsed.Notes + "\n")
	}
	if !parsed.HasKnownFields {
		b.WriteString("\n(scope_json is configured but no valid targets/exclude/notes fields were recognized; the raw content is for reference)\n```json\n")
		b.WriteString(truncateRunes(raw, 1200))
		b.WriteString("\n```\n")
	}
	b.WriteString("\nIf a target is not within the authorized targets or hits exclude, active scanning/exploitation is forbidden; continue only after the user explicitly expands authorization.\n")
	if parsed.StrictTargets && len(parsed.Targets) > 0 {
		b.WriteString("The current project has **strict target allowlist mode (strict_targets)** enabled: apart from read-only records and public-material searches, every tool call against a non-targets host or IP is forcibly intercepted by the program.\n")
	}
	if parsed.TimeWindowError != "" {
		b.WriteString("\n**Authorized testing window alert**: the window configuration has errors (" + parsed.TimeWindowError + "); until an administrator fixes it, active probing tools are blocked by the gate by default.\n")
	} else {
		if len(parsed.AuthorizedWindows) > 0 {
			b.WriteString("\n**Authorized testing windows (authorized_windows)**:\n")
			for _, w := range parsed.AuthorizedWindows {
				b.WriteString("- " + FormatTimeWindowSummary(w) + "\n")
			}
		}
		if len(parsed.BlackoutWindows) > 0 {
			b.WriteString("\n**No-test blackout windows (blackout_windows · highest-priority block)**:\n")
			for _, w := range parsed.BlackoutWindows {
				b.WriteString("- " + FormatTimeWindowSummary(w) + "\n")
			}
		}
	}
	b.WriteString(noise)
	return promptguard.Neutralize(b.String())
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// BuildProjectDerivedLedgerBlock 构建项目派生上下文（事实黑板索引 + 资产库 + 检索集合），供 CSAI_DATA 包络包裹。
func BuildProjectDerivedLedgerBlock(db *database.DB, projectID string, cfg config.ProjectConfig, conversationIDs ...string) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return "", nil
	}
	proj, err := db.GetProject(projectID)
	if err != nil {
		return "", err
	}
	if proj.Status == database.ProjectStatusArchived {
		return "", nil
	}
	var parts []string
	if cfg.Enabled {
		index, err := BuildFactIndexBlock(db, projectID, cfg, conversationIDs...)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(index) != "" {
			parts = append(parts, index)
		}
	}
	vis := database.FactVisibility{CanReadProjects: true, ProjectScope: database.RBACScopeAll, CanReadConversations: true, ConversationScope: database.RBACScopeAll}
	if len(conversationIDs) > 0 {
		var owner string
		_ = db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM conversations WHERE id=?`, conversationIDs[0]).Scan(&owner)
		if owner != "" {
			if resolved, err := db.FactVisibilityFor(owner); err == nil {
				vis = resolved
			}
		}
	}
	access := database.RBACListAccess{Scope: database.RBACScopeAll}
	if vis.UserID != "" {
		scope := vis.ProjectScope
		if scope == "" || scope == "none" {
			scope = database.RBACScopeOwn
		}
		access = database.RBACListAccess{UserID: vis.UserID, Scope: scope}
	}
	if library, err := BuildAssetLibraryBlock(db, projectID, access); err != nil {
		return "", err
	} else if strings.TrimSpace(library) != "" {
		parts = append(parts, library)
	}
	if collections, err := BuildCollectionBlock(db, projectID, vis); err != nil {
		return "", err
	} else if strings.TrimSpace(collections) != "" {
		parts = append(parts, collections)
	}
	return strings.Join(parts, "\n\n"), nil
}

// BuildProjectBlackboardBlock 组合测试范围 + 事实黑板索引。
func BuildProjectBlackboardBlock(db *database.DB, projectID string, cfg config.ProjectConfig, conversationIDs ...string) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return "", nil
	}
	proj, err := db.GetProject(projectID)
	if err != nil {
		return "", err
	}
	parts := []string{}
	if scope := strings.TrimSpace(BuildScopeBlock(proj)); scope != "" {
		parts = append(parts, scope)
	}
	if proj.Status == database.ProjectStatusArchived {
		return strings.Join(append(parts, "The project is archived. Project facts and continuation memory are viewable in the console."), "\n\n"), nil
	}
	derived, err := BuildProjectDerivedLedgerBlock(db, projectID, cfg, conversationIDs...)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(derived) != "" {
		parts = append(parts, derived)
	}
	return strings.Join(parts, "\n\n"), nil
}

// BuildCollectionBlock lists named asset collections visible to the caller.
func BuildCollectionBlock(db *database.DB, projectID string, vis database.FactVisibility) (string, error) {
	items, err := db.ListAssetCollections(projectID)
	if err != nil || len(items) == 0 {
		return "", err
	}
	if len(items) > 20 {
		items = items[:20]
	}
	var b strings.Builder
	b.WriteString("## Saved retrieval results\n")
	b.WriteString("These are only named subsets of the asset library, sourced from information gathering. When no subset is specified, the scope of conversations, batch tasks, and deep assessments remains the project asset library above. Confirmed observations count only project facts the current account can read and that have successful receipts; they do not mean scanning has occurred.\n")
	for _, item := range items {
		total, observed, err := db.ObservationCoverageVisible(database.RBACListAccess{UserID: vis.UserID, Scope: vis.ProjectScope}, vis, item.ID)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "- %s (%s): %d visible assets, %d confirmed observations\n", item.Name, item.ID, total, observed)
	}
	return b.String(), nil
}

// BuildAssetLibraryBlock describes the project assets shared by chat, batch
// tasks and deep assessment. A named collection is not required.
func BuildAssetLibraryBlock(db *database.DB, projectID string, access database.RBACListAccess) (string, error) {
	projectID = strings.TrimSpace(projectID)
	if db == nil || projectID == "" {
		return "", nil
	}
	assets, total, err := db.ListAssets(12, 0, database.AssetListFilter{ProjectID: projectID}, access)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("## Project asset library\n")
	b.WriteString("Conversations, batch tasks, and deep assessments share the same asset set here. Do not assume there are no targets just because there is no asset collection.\n")
	if total == 0 {
		b.WriteString("No distilled assets in the library yet. This is normal at the start of a conversation or task: targets, assets, and scope are governed by the project's test scope (operator scope_json; view via get_project_scope) and what the user has stated in the conversation. Execute against authorized targets, and write confirmed ones back to this project with create_asset. Do not treat the absence of records as lack of authorization.\n")
		return b.String(), nil
	}
	fmt.Fprintf(&b, "%d readable assets currently. Up to 12 listed below; read the rest with query_assets paginated by this project; write newly discovered targets into this project with create_asset.\n", total)
	for _, asset := range assets {
		fmt.Fprintf(&b, "- %s\n", assetLibraryLine(asset))
	}
	return b.String(), nil
}

func assetLibraryLine(asset *database.Asset) string {
	name := asset.Domain
	if name == "" {
		name = asset.IP
	}
	if name == "" {
		name = asset.Host
	}
	target := name
	if asset.Port > 0 {
		target = fmt.Sprintf("%s:%d", name, asset.Port)
	}
	if asset.Protocol != "" {
		target += " " + asset.Protocol
	}
	return target + "（" + asset.ID + "）"
}

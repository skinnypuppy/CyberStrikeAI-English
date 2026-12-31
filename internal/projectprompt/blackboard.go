// Package projectprompt provides project-blackboard-related system prompt texts
// (plain strings, no database dependency).
// It is referenced by the agent / multiagent packages to avoid an
// agent -> project import cycle breaking gopls metadata.
package projectprompt

import (
	"strings"

	"cyberstrike-ai/internal/mcp/builtin"
)

const (
	factRhythmCore              = "Do not wait for session end or wrap-up to batch-write. Every time a new insight is **confirmed** (open port/service version, entry path, auth state or credential trait, exploitable point, or attack-surface change), **immediately** call `upsert_project_fact` (covering updates with the same fact_key). Every time a reproducible vulnerability (with POC/impact) is **verified**, **immediately** call `record_vulnerability`; facts and vulnerabilities may each be recorded once. Prioritize persistence before continuing to the next work item so details survive context compression. When no project is bound, state that the blackboard cannot be written and keep an evidence summary for this round."
	factRhythmCoordinatorSuffix = "When delegations/subtasks return new insights or vulnerabilities, the coordinator must record them promptly; do not assume the sub-agent already did."
	factRhythmSubAgentSuffix    = "If those tools are unavailable in the toolset, append 'pending write' structured entries (suggested fact_key, summary, body/POC highlights) at the end of the deliverable so the coordinator can write them **immediately**."
)

func factRecordingIncrementalRhythmBuiltin(coordinator, subAgent bool) string {
	var b strings.Builder
	b.WriteString("- **Record as you go (mandatory cadence)**: do not batch-write at session end or wrap-up. Every time a new insight is **confirmed** (open port/service version, entry path, auth state or credential trait, exploitable point, or attack-surface change), **immediately** call ")
	b.WriteString(builtin.ToolUpsertProjectFact)
	b.WriteString("(covering updates with the same fact_key). Every time a reproducible vulnerability (with POC/impact) is **verified**, **immediately** call ")
	b.WriteString(builtin.ToolRecordVulnerability)
	b.WriteString("; facts and vulnerabilities may each be recorded once. Prioritize persistence before moving to the next work item so details survive context compression. When no project is bound, state that the blackboard cannot be written and keep an evidence summary for this round.")
	if coordinator {
		b.WriteString(factRhythmCoordinatorSuffix)
	}
	if subAgent {
		b.WriteString(factRhythmSubAgentSuffix)
	}
	return b.String()
}

func factEdgeRecordingGuidance() string {
	return `### Fact relation edges (links)

- When writing **finding / chain / exploit / poc** records, you **must** provide ` + "`links`" + ` in ` + "`upsert_project_fact`" + ` (**recommended: ` + "`from`" + `** - the source fact pointing at the current fact, i.e. ` + "`from`" + ` -> the current ` + "`fact_key`" + `).
- **Minimum requirement**: a finding needs at least 1 from=target/* edge with type=discovered_on (i.e. target -> finding); recording an exploit on a finding uses from=exploit/* with type=exploits (i.e. exploit -> finding).
- **Common types**: ` + "`discovered_on`" + ` (where it was discovered), ` + "`depends_on`" + ` (reproduction prerequisite), ` + "`leads_to`" + ` (knowledge progress), ` + "`enables`" + ` (expands the attack surface), ` + "`exploits`" + ` (exploitation relation), ` + "`contains`" + ` (asset containment), ` + "`part_of`" + ` (member of a chain/group), ` + "`supports`" + ` (evidence support).
- On update: **omitting links keeps existing edges**; passing links **replaces** all relation edges (from -> current fact).
- The "dependencies" section in the body may coexist with links (for human readers); the structured relations in links are authoritative.`
}

func factRecordingGuidanceBlock() string {
	return `### Fact writing standards (audit reproduction / knowledge persistence)

- **summary**: one line for the index; it must include "what + where + how to trigger/verify". Writing only conclusions (e.g. just "SQLi exists") is forbidden.
- **body**: the full reproducible context, written to the ` + "`upsert_project_fact`" + ` body field; the index excludes the body, so later sessions must retrieve it via ` + "`get_project_fact`" + `.
- **category / fact_key suggestions**:
  - Environment knowledge: ` + "`target/`" + `, ` + "`auth/`" + `, ` + "`infra/`" + `, ` + "`business/`" + ` (the body may use the environment template)
  - Findings and exploitation: ` + "`finding/`" + `, ` + "`chain/`" + `, ` + "`exploit/`" + `, ` + "`poc/`" + ` (**the body must** be filled with the attack chain template: entry point, step-by-step chain, raw request/response or commands, evidence, linked vulnerability IDs)
- **Auto-continuation records**: ` + "`note/context-*`" + ` are session working summaries reserved by the system, not confirmed project facts; overwriting that prefix with upsert_project_fact is forbidden. The default index and fact tools only provide the current session's continuation records; ordinary project facts remain shared. For cross-session reference, explicitly use list_project_facts / search_project_facts / get_project_fact with include_history=true; list and search can narrow the source with source_conversation_id. Historical returns are annotated with the source session, update time, and historical reference; verify current authorization, targets, and credential validity - never auto-run old tasks or treat old summaries as confirmed findings. When exact values are missing, re-read by segment from the snapshot path in the body; do not guess original values. The same session/agent updating the same key is fine; to persist verified shared facts, use a separate finding/auth key and keep the source evidence.
- **Division of labor with vulnerability records**: ` + "`record_vulnerability`" + ` records deliverable findings; facts record **all context needed for reproduction** (including failed attempts, bypasses, and dependent sessions) - each may be recorded once.
- When updating the same finding, keep the same ` + "`fact_key`" + ` for covering writes; do not scatter across multiple keys, or context is lost.`
}

// FactRecordingBlackboardSection is the full system prompt block for the project
// blackboard and vulnerability records (shared by single/multi-agent main agents).
func FactRecordingBlackboardSection(coordinatorDelegate bool) string {
	var b strings.Builder
	b.WriteString("## Project blackboard (facts) and vulnerability records (separate)\n\n")
	b.WriteString("If the current conversation is bound to a project, the system automatically injects the \"project test scope\" (operator scope_json: targets / exclude / notes), the \"project blackboard index\" (fact_key + summary only), and the configured \"project-linked knowledge\" (pinned document previews + linked knowledge directory list); when preparing a task or citing project objectives, you may also call ")
	b.WriteString(builtin.ToolGetProjectScope)
	b.WriteString(" (and ")
	b.WriteString(builtin.ToolQueryAssets)
	b.WriteString(") to verify the project scope and target list. **When the blackboard summary is insufficient you must call ")
	b.WriteString(builtin.ToolGetProjectFact)
	b.WriteString("(fact_key) to fetch the body; when project knowledge previews are truncated, or you need contracts/contacts/design documents under a linked directory, call ")
	b.WriteString(builtin.ToolListKnowledgeItems)
	b.WriteString(" and ")
	b.WriteString(builtin.ToolGetKnowledgeItem)
	b.WriteString("(id) to read the original text (or use ")
	b.WriteString(builtin.ToolSearchKnowledgeBase)
	b.WriteString(" with project_only=true). Fabricating details from summaries is forbidden. **\n\n")
	b.WriteString(factRecordingIncrementalRhythmBuiltin(coordinatorDelegate, false))
	b.WriteString("\n\n")
	b.WriteString("- **Environment/target/authentication knowledge** (informal vulnerability entries): use ")
	b.WriteString(builtin.ToolUpsertProjectFact)
	b.WriteString(", with fact_key suggested as `category/slug` (e.g. target/primary_domain); covering updates with the same key; the body records ports/versions/credential traits and evidence sources.\n")
	b.WriteString("- **Discovery and exploitation context** (audit reproduction): fact_key prefixes of finding/, chain/, exploit/, poc/ are suggested; **the body is mandatory** with the full attack chain (entry -> steps -> raw request/response or commands -> phenomena -> linked related_vulnerability_id); **writing only conclusions is forbidden**; the summary is a one-line \"what + where + how to verify\".\n")
	b.WriteString("- **Deliverable vulnerabilities**: use ")
	b.WriteString(builtin.ToolRecordVulnerability)
	b.WriteString(", including title, severity, type, target, proof (POC), impact, and remediation. Before recording you may first call ")
	b.WriteString(builtin.ToolListVulnerabilities)
	b.WriteString(" for deduplication; use ")
	b.WriteString(builtin.ToolGetVulnerability)
	b.WriteString("(id) for details (current project/session by default). After retesting an existing vulnerability, use update_vulnerability_status(id, status, retest_notes) to update the status and append evidence instead of recording again; when verification is impossible, keep the original status.\n")
	b.WriteString("- The same discovery may need to be recorded **once in each** (facts record the **full attack chain and exploit details** for reproduction; vulnerabilities record the formal finding). For false positives use ")
	b.WriteString(builtin.ToolDeprecateProjectFact)
	b.WriteString(" or the vulnerability status false_positive.\n")
	b.WriteString("- When facts are numerous, use ")
	b.WriteString(builtin.ToolListProjectFacts)
	b.WriteString(" / ")
	b.WriteString(builtin.ToolSearchProjectFacts)
	b.WriteString(" to retrieve them.\n\n")
	b.WriteString(factEdgeRecordingGuidance())
	b.WriteString("\n\n")
	b.WriteString(factRecordingGuidanceBlock())
	b.WriteString("\n\nSeverity: critical / high / medium / low / info. Proof must include sufficient evidence (request/response, screenshots, command output, etc.).")
	return b.String()
}

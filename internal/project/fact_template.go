package project

import (
	"fmt"
	"strings"
)

// 事实 category 常量（写入 upsert_project_fact 的 category 字段）。
const (
	FactCategoryTarget   = "target"
	FactCategoryAuth     = "auth"
	FactCategoryInfra    = "infra"
	FactCategoryBusiness = "business"
	FactCategoryFinding  = "finding"
	FactCategoryChain    = "chain"
	FactCategoryExploit  = "exploit"
	FactCategoryPOC      = "poc"
	FactCategoryNote     = "note"
)

// RequiresAttackChainBody 判断该事实是否应携带可复现的攻击链 / exploit 详情（写在 body，非仅 summary）。
func RequiresAttackChainBody(category, factKey string) bool {
	c := strings.ToLower(strings.TrimSpace(category))
	switch c {
	case FactCategoryFinding, FactCategoryChain, FactCategoryExploit, FactCategoryPOC, "vuln":
		return true
	}
	key := strings.ToLower(strings.TrimSpace(factKey))
	for _, prefix := range []string{"finding/", "chain/", "exploit/", "poc/"} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// IsSparseFactBody 攻击链类事实 body 过短或缺少关键段落时返回 true（软校验，不阻断写入）。
func IsSparseFactBody(category, factKey, body string) bool {
	if !RequiresAttackChainBody(category, factKey) {
		return false
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return true
	}
	lower := strings.ToLower(body)
	// 至少应包含可复现线索：步骤/请求/命令/代码块 之一
	hasSteps := strings.Contains(lower, "attack chain") || strings.Contains(lower, "## Attack") ||
		strings.Contains(lower, "## exploit") || strings.Contains(lower, "## poc")
	hasHTTP := strings.Contains(lower, "```http") || strings.Contains(lower, "```bash") ||
		strings.Contains(lower, "curl ") || strings.Contains(lower, "get ") || strings.Contains(lower, "post ")
	hasReq := strings.Contains(lower, "request") || strings.Contains(lower, "response") || strings.Contains(lower, "payload")
	// 无攻击链/POC/请求等结构线索，视为仅结论性描述（不论长短）
	return !(hasSteps || hasHTTP || hasReq)
}

// FactBodyTemplate 按 category 返回建议的 body Markdown 骨架（供 Agent 填入真实内容）。
func FactBodyTemplate(category, factKey string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(factKey)), "artifact/") {
		return artifactFactBodyTemplate
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(factKey)), "test/") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(factKey)), "negative/") {
		return testResultFactBodyTemplate
	}
	if RequiresAttackChainBody(category, factKey) {
		return attackChainFactBodyTemplate
	}
	return envFactBodyTemplate
}

const attackChainFactBodyTemplate = `## Conclusion (verifiable, one sentence)
<Do not merely state "vulnerability exists"; specify type + location + trigger condition>

## Target and entry
- Target: <URL / IP:Port / hostname>
- Entry: <path / interface / parameter>
- Preconditions: <anonymous / role / Cookie / other dependencies>

## Attack chain (step-by-step reproducible)
1. <recon/discovery>
2. <exploit/trigger>
3. <impact proof (file read, RCE echo, unauthorized data, etc.)>

## Exploit / POC
### Request
` + "```http\n<METHOD> <path> HTTP/1.1\nHost: ...\n...\n\n<body>\n```" + `

### Response / phenomenon
<key response fragments, status codes, differences>

### Command / script (if any)
` + "```bash\n<command>\n```" + `

## Key evidence
- <tool output summary / screenshot path / session or message ID>

## Relations
- related_vulnerability_id: <optional, the id from record_vulnerability>
- links (upsert args): [{ "from": "<fact_key>", "type": "discovered_on|..." }] (from → current fact)
- dependent facts (human-readable body mirror): <fact_key, e.g. auth/session_cookie>

## Notes and uncertainties
<unverified assumptions, environment differences, bypass attempt records>`

const envFactBodyTemplate = `## Summary
<core understanding of this fact>

## Details
<ports/versions/paths/credential traits/business rules, etc.>

## Source and evidence
<command output, response fragments, discovery time>

## Relations
- related fact_key: <optional>`

// SparseBodyWarning is the tool-return hint when an attack-chain-class fact body is too thin (does not block saving).
func SparseBodyWarning(category, factKey string) string {
	if !IsSparseFactBody(category, factKey, "") {
		return ""
	}
	return fmt.Sprintf(
		"\n\n⚠ Note: category=%q / fact_key=%q is an attack-chain-class fact, but the body is empty or too brief. Add the complete attack chain and POC (see the template) to support later audit and reproduction.\nSuggested body skeleton:\n%s",
		category, factKey, FactBodyTemplate(category, factKey),
	)
}

// SparseBodyWarningIfNeeded appends a warning based on the actual body.
func SparseBodyWarningIfNeeded(category, factKey, body string) string {
	if !IsSparseFactBody(category, factKey, body) {
		return ""
	}
	return SparseBodyWarning(category, factKey)
}

const artifactFactBodyTemplate = `## Deliverable and verification status
<purpose, applicable targets/entries; verified success / failed / unverified>

## Files and invocation
- project working directory relative path: artifacts/<filename>
- dependencies and versions: <dependency files, install/run environment>
- invocation method and variable parameters: <commands, inputs/outputs; auth references auth/*>

## Verification evidence
<verification time, raw command/output, applicable conditions; do not infer success from file existence>

## Relations
<source session, dependent fact_key, related_vulnerability_id>`

const testResultFactBodyTemplate = `## Tested conditions
<target, entry, parameters, identity/auth, version, test time>

## Method and evidence
<requests/commands, response differences, tool output; errors/timeouts must be marked separately>

## Conclusion and boundaries
<succeeded / not found under tested conditions / blocked / pending verification; do not generalize to untested entries>

## Retest trigger conditions
<target/entry/identity/version changes, insufficient original evidence, or user-requested retest>

## Relations
<source session, script artifact/*, related facts/vulnerability IDs>`

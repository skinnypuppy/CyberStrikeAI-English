package handler

import (
	"strings"

	"cyberstrike-ai/internal/database"
)

// WebshellSkillHintDefault 对话页 / Agent 单代理共用的 Skills 说明，放在 webshell 上下文末尾，
// 供 AI 选择 skill 加载入口时参考。
const WebshellSkillHintDefault = "For skill packages, use the built-in `skill` tool in a 'Multi-agent / Agent DeepAgent' session to load progressively."

// WebshellSkillHintMultiAgent 多代理 / Agent 多代理准备阶段使用的 Skills 说明
const WebshellSkillHintMultiAgent = "For skill packages, use the Agent multi-agent's built-in `skill` tool."

// webshellAssistantToolList AI 助手在 WebShell 上下文下允许使用的工具清单（展示给模型用）。
// 注意：此处只是展示字符串，真正的权限限制是在调用方设置的 roleTools 切片里。
const webshellAssistantToolList = "webshell_exec、webshell_file_list、webshell_file_read、webshell_file_write、record_vulnerability、list_vulnerabilities、get_vulnerability、get_project_scope、upsert_project_fact、get_project_fact、list_project_facts、search_project_facts、deprecate_project_fact、restore_project_fact、list_knowledge_risk_types、list_knowledge_items、get_knowledge_item、search_knowledge_base"

// BuildWebshellAssistantContext 根据连接信息与用户原始消息组装 AI 助手的上下文提示词。
// 上下文包含：连接 ID、备注、目标系统（及对应命令集建议）、响应编码、可用工具清单、Skills 加载入口、
// 以及最终的用户请求。调用方只需要决定 skillHint 的文案（默认使用 WebshellSkillHintDefault）。
//
// 之所以把这段逻辑抽到共享函数里，是为了避免 agent.go / multi_agent_prepare.go 等多处复制粘贴，
// 并确保当我们升级 OS / Encoding 文案时只需要改一处、测一处、同步生效。
func BuildWebshellAssistantContext(conn *database.WebShellConnection, skillHint, userMsg string) string {
	if conn == nil {
		// 兜底：调用方已保证 conn 非 nil，这里只是防御性返回原消息
		return userMsg
	}
	remark := conn.Remark
	if remark == "" {
		remark = conn.URL
	}

	targetOS := resolveWebshellOS(conn.OS, conn.Type) // 归一为 "linux" / "windows"
	encoding := normalizeWebshellEncoding(conn.Encoding)
	if skillHint == "" {
		skillHint = WebshellSkillHintDefault
	}

	var b strings.Builder
	b.Grow(512 + len(userMsg))

	b.WriteString("[WebShell assistant context] connection ID: ")
	b.WriteString(conn.ID)
	b.WriteString(", notes: ")
	b.WriteString(remark)
	b.WriteByte('\n')

	// 目标系统：明确告诉 AI 能用/不能用的命令集，避免它对着 Windows 发 ls/cat/rm
	b.WriteString("- target system: ")
	b.WriteString(describeTargetOSForPrompt(targetOS))
	b.WriteByte('\n')

	// 响应编码：仅在非 auto 时显式告知，auto 模式由后端自适应，不打扰模型
	if encHint := describeEncodingForPrompt(encoding); encHint != "" {
		b.WriteString("- response encoding: ")
		b.WriteString(encHint)
		b.WriteByte('\n')
	}

	// 工具清单 & connection_id 约束：保持旧有表达，AI 已熟悉
	b.WriteString("available tools (used only when operating on this connection; fill connection_id with \"")
	b.WriteString(conn.ID)
	b.WriteString("\"）：")
	b.WriteString(webshellAssistantToolList)
	b.WriteString(". Record as you go: call upsert_project_fact for each new confirmed insight and record_vulnerability for each verified vulnerability; do not wait for the session to end.")
	b.WriteString(skillHint)
	b.WriteString("\n\nUser request: ")
	b.WriteString(userMsg)

	return b.String()
}

// describeTargetOSForPrompt 返回某个 OS 对应的中文描述 + 推荐命令集 + 反例，
// 命令列表覆盖文件管理最常用的 6 类动作（查看/读/删/改名/建目录/查找），让 AI 能直接照抄。
func describeTargetOSForPrompt(targetOS string) string {
	switch targetOS {
	case "windows":
		return "Windows (prefer cmd/PowerShell: dir /a, type, del /q /f, move /y, md, ren; " +
			"use `dir /s /b filter-word` or PowerShell `Get-ChildItem -Recurse` to find files;" +
			"avoid Unix commands such as ls / cat / rm / mv / find, otherwise `is not recognized as an internal or external command` is returned)"
	case "linux":
		return "Linux/Unix (prefer sh/bash: ls -la, cat, rm -f, mv, mkdir -p; " +
			"use `find /path -name '*pattern*'` to find files;" +
			"avoid Windows commands such as dir, type, del, move)"
	default:
		// 理论上不会走到这里，resolveWebshellOS 已经兜底
		return "unknown (run `uname || ver` first to probe before choosing the command set)"
	}
}

// describeEncodingForPrompt 返回响应编码的人类可读描述；auto 返回空串以减少 token。
func describeEncodingForPrompt(encoding string) string {
	switch encoding {
	case "utf-8":
		return "UTF-8 (target is natively UTF-8; no extra decoding)"
	case "gbk":
		return "GBK (Chinese Windows; the backend transcodes to UTF-8 automatically - large numbers of \\uFFFD replacement characters mean the command failed or encoding detection was wrong)"
	case "gb18030":
		return "GB18030 (the backend transcodes to UTF-8 automatically)"
	default:
		return ""
	}
}

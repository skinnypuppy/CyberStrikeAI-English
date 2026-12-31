package project

import "strings"

// VisionImageSectionMarker 图片分析 section 标题（与 AppendVisionImageAnalysisIfReady 注入一致）。
const VisionImageSectionMarker = "## Image analysis"

// VisionImageAnalysisSection 单/多代理共用的图片分析提示（analyze_image；上下文仅保留文字摘要）。
func VisionImageAnalysisSection() string {
	var b strings.Builder
	b.WriteString(VisionImageSectionMarker)
	b.WriteString("\n\n")
	b.WriteString("- For image files (screenshots, captchas, login pages, report figures), if the analyze_image tool exists, pass the file path on the server for analysis.\n")
	b.WriteString("- Do not use read_file on binary images expecting to understand the content; the '📎 xxx.png: /path' in user messages is the path to pass to analyze_image.\n")
	b.WriteString("- Captchas: if already saved as a local image (e.g. captcha.png) from the page or API, use analyze_image with the question 'output captcha characters only'; on failure, refresh the captcha, re-save, and retry; do not expect a single read to solve complex sliders/behavioral captchas.\n")
	b.WriteString("- When delegating sub-agents, if the subtask includes captcha/screenshot reading, state the image path and expected output format in the task description.\n")
	return b.String()
}

// AppendVisionImageAnalysisIfReady 仅在 vision.enabled 且 model 已配置时追加图片分析提示。
func AppendVisionImageAnalysisIfReady(base string, visionReady bool) string {
	if !visionReady {
		return base
	}
	return AppendSystemPromptBlock(base, VisionImageAnalysisSection())
}

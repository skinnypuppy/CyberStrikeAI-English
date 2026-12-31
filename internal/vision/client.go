package vision

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/multiagent"
)

// Client 调用独立 Vision ChatModel（单次 Generate）。
type Client struct {
	cfg     config.VisionConfig
	mainOA  config.OpenAIConfig
	runtime config.AgentRuntimeConfig
}

// NewClient 构造视觉客户端。
func NewClient(visionCfg config.VisionConfig, mainOpenAI config.OpenAIConfig, runtime config.AgentRuntimeConfig) *Client {
	return &Client{cfg: visionCfg, mainOA: mainOpenAI, runtime: runtime}
}

// Analyze 将图片字节送入 VL 模型并返回文本描述。
func (c *Client) Analyze(ctx context.Context, img ImagePayload, question string) (string, error) {
	if len(img.Bytes) == 0 {
		return "", fmt.Errorf("empty image payload")
	}
	mime := strings.TrimSpace(img.MIMEType)
	if mime == "" {
		mime = "image/jpeg"
	}
	oa := c.cfg.OpenAICfgEffective(c.mainOA)
	if strings.TrimSpace(oa.APIKey) == "" {
		return "", fmt.Errorf("vision API key is empty (set vision.api_key or openai.api_key)")
	}
	if strings.TrimSpace(oa.Model) == "" {
		return "", fmt.Errorf("vision model is empty")
	}

	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.cfg.TimeoutSecondsEffective())*time.Second)
	defer cancel()

	return multiagent.CompleteVisionWithRuntime(ctx, c.runtime, oa, multiagent.SingleShot{
		Message: buildVisionPrompt(question),
		Images:  []agentruntime.Image{{MIMEType: mime, Data: img.Bytes}},
	})
}

func buildVisionPrompt(question string) string {
	q := strings.TrimSpace(question)
	if q == "" {
		q = "Give a generic description of the image focused on authorized security testing scenarios (visible text, forms, buttons, captchas, error messages, tech stack hints)."
	}
	extra := ""
	if looksLikeCaptchaQuestion(q) {
		extra = "\nFor captchas: output only the character sequence you can read, with no spaces, punctuation, or explanations; state clearly if it is unreadable."
	}
	return `You are an authorized security testing assistant. Answer the user's question based on the image, describing only what you can confirm from the image, and do not fabricate.
User question: ` + q + extra
}

func looksLikeCaptchaQuestion(q string) bool {
	s := strings.ToLower(q)
	for _, kw := range []string{"captcha", "captcha", "verification code", "verify code", "vcode", "captcha"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return strings.Contains(s, "output only") && (strings.Contains(s, "characters") || strings.Contains(s, "character"))
}

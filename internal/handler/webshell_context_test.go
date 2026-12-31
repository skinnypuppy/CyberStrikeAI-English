package handler

import (
	"strings"
	"testing"

	"cyberstrike-ai/internal/database"
)

func TestBuildWebshellAssistantContext_WindowsExplicit(t *testing.T) {
	conn := &database.WebShellConnection{
		ID:       "ws_win01",
		Remark:   "IIS Windows 靶机",
		URL:      "http://example.com/shell.php",
		Type:     "php",
		OS:       "windows",
		Encoding: "gbk",
	}
	got := BuildWebshellAssistantContext(conn, WebshellSkillHintDefault, "列出currentdirectory并告诉我 flag 在哪")

	mustContain(t, got,
		"[WebShell assistant context]",
		"ws_win01",
		"IIS Windows 靶机",
		"- target system: Windows",
		"dir /a",
		"move /y",
		"avoid Unix commands such as ls / cat / rm",
		"response encoding: GBK",
		"the backend transcodes to UTF-8 automatically",
		"fill connection_id with \"ws_win01\"",
		"webshell_exec, webshell_file_list",
		WebshellSkillHintDefault,
		"User request: 列出currentdirectory并告诉我 flag 在哪",
	)
	// Windows 场景下不应出现 Linux command推荐
	mustNotContain(t, got, "prefer sh/bash")
}

func TestBuildWebshellAssistantContext_LinuxAutoFromPHP(t *testing.T) {
	conn := &database.WebShellConnection{
		ID:       "ws_lnx01",
		Remark:   "", // testnotes为空时 fallback URL
		URL:      "http://example.com/a.php",
		Type:     "php",
		OS:       "auto", // auto + php → linux
		Encoding: "",     // auto 编码不显式hint
	}
	got := BuildWebshellAssistantContext(conn, WebshellSkillHintDefault, "看看 /etc/passwd")

	mustContain(t, got,
		"connection ID: ws_lnx01",
		"notes: http://example.com/a.php", // notes空时 fallback URL
		"- target system: Linux/Unix",
		"ls -la",
		"mkdir -p",
		"avoid Windows commands such as dir, type, del, move",
		"User request: 看看 /etc/passwd",
	)
	// encoding=auto 不应出现"response encoding: "这一行
	mustNotContain(t, got, "response encoding: ")
	// Linux 场景不应出现 Windows command
	mustNotContain(t, got, "prefer cmd/PowerShell")
}

func TestBuildWebshellAssistantContext_AutoFromASPDefaultsToWindows(t *testing.T) {
	// 保留向后兼容：旧连接没配 os，shellType=asp 时应视为 Windows
	conn := &database.WebShellConnection{
		ID:       "ws_asp01",
		Remark:   "老 ASP 靶机",
		Type:     "asp",
		OS:       "", // 空串等同 auto
		Encoding: "gb18030",
	}
	got := BuildWebshellAssistantContext(conn, WebshellSkillHintMultiAgent, "查current用户")

	mustContain(t, got,
		"- target system: Windows",
		"response encoding: GB18030",
		"the backend transcodes to UTF-8 automatically",
		WebshellSkillHintMultiAgent,
	)
	// 多代理 skill 文案里没有 DeepAgent，不应混入 default 文案
	mustNotContain(t, got, "DeepAgent")
}

func TestBuildWebshellAssistantContext_MultiAgentSkillHint(t *testing.T) {
	conn := &database.WebShellConnection{ID: "ws_m1", Remark: "x", Type: "php", OS: "linux"}
	got := BuildWebshellAssistantContext(conn, WebshellSkillHintMultiAgent, "hi")
	mustContain(t, got, WebshellSkillHintMultiAgent)
	mustNotContain(t, got, "DeepAgent")
}

func TestBuildWebshellAssistantContext_DefaultSkillHintFallback(t *testing.T) {
	conn := &database.WebShellConnection{ID: "ws_d1", Remark: "x", Type: "php", OS: "linux"}
	// skillHint 传空characters串时应回退到 default
	got := BuildWebshellAssistantContext(conn, "", "hi")
	mustContain(t, got, WebshellSkillHintDefault)
}

func TestBuildWebshellAssistantContext_UTF8EncodingIsAnnotated(t *testing.T) {
	conn := &database.WebShellConnection{
		ID: "ws_u1", Remark: "u", Type: "jsp", OS: "linux", Encoding: "utf-8",
	}
	got := BuildWebshellAssistantContext(conn, WebshellSkillHintDefault, "hi")
	mustContain(t, got, "response encoding: UTF-8", "target is natively UTF-8")
}

func TestBuildWebshellAssistantContext_NilConnReturnsUserMsg(t *testing.T) {
	// 防御性：conn == nil 时不 panic，直接返回原消息
	got := BuildWebshellAssistantContext(nil, WebshellSkillHintDefault, "just the message")
	if got != "just the message" {
		t.Errorf("nil conn should return userMsg as-is, got %q", got)
	}
}

func TestDescribeTargetOSForPrompt(t *testing.T) {
	cases := map[string][]string{
		"windows": {"Windows", "dir /a", "move /y", "PowerShell"},
		"linux":   {"Linux/Unix", "ls -la", "mkdir -p"},
		"":        {"unknown", "uname"}, // 防御性分支
	}
	for in, wants := range cases {
		got := describeTargetOSForPrompt(in)
		for _, w := range wants {
			if !strings.Contains(got, w) {
				t.Errorf("describeTargetOSForPrompt(%q) should contain %q, got: %s", in, w, got)
			}
		}
	}
}

func TestDescribeEncodingForPrompt(t *testing.T) {
	cases := map[string]string{
		"utf-8":   "UTF-8",
		"gbk":     "GBK",
		"gb18030": "GB18030",
		"auto":    "",
		"":        "",
	}
	for in, want := range cases {
		got := describeEncodingForPrompt(in)
		if want == "" && got != "" {
			t.Errorf("describeEncodingForPrompt(%q) should return empty string, got: %s", in, got)
		}
		if want != "" && !strings.Contains(got, want) {
			t.Errorf("describeEncodingForPrompt(%q) should contain %q, got: %s", in, want, got)
		}
	}
}

// ---- 小tool ----

func mustContain(t *testing.T, text string, substrings ...string) {
	t.Helper()
	for _, s := range substrings {
		if !strings.Contains(text, s) {
			t.Errorf("expected text to contain %q\n--- text ---\n%s", s, text)
		}
	}
}

func mustNotContain(t *testing.T, text string, substrings ...string) {
	t.Helper()
	for _, s := range substrings {
		if strings.Contains(text, s) {
			t.Errorf("text should not contain %q\n--- text ---\n%s", s, text)
		}
	}
}

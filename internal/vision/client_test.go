package vision

import "testing"

func TestLooksLikeCaptchaQuestion(t *testing.T) {
	if !looksLikeCaptchaQuestion("identify verification code, only output characters") {
		t.Fatal("expected captcha hint")
	}
	if looksLikeCaptchaQuestion("descriptionlogin页布局") {
		t.Fatal("expected non-captcha")
	}
}

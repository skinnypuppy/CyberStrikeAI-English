package vision

import "testing"

func TestLooksLikeCaptchaQuestion(t *testing.T) {
	if !looksLikeCaptchaQuestion("识别verification码，只outputcharacters") {
		t.Fatal("expected captcha hint")
	}
	if looksLikeCaptchaQuestion("descriptionlogin页布局") {
		t.Fatal("expected non-captcha")
	}
}

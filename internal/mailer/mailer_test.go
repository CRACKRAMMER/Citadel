package mailer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/config"
)

func TestResendMailerSend(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/emails" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"email_123"}`))
	}))
	defer srv.Close()

	m := NewResend("re_test_secret", "Citadel <noreply@notify.example.com>", srv.Client())
	m.baseURL = srv.URL

	subject, textBody, htmlBody := BuildOTPMessage("Citadel", "<InkPlay>", "register", "482913", 10*time.Minute)
	if err := m.Send(context.Background(), Message{
		To:       "player@example.com\r\nBcc:evil@example.com",
		Subject:  subject,
		TextBody: textBody,
		HTMLBody: htmlBody,
	}); err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	if gotAuth != "Bearer re_test_secret" {
		t.Fatalf("unexpected Authorization header %q", gotAuth)
	}
	toSlice, _ := gotBody["to"].([]any)
	if len(toSlice) != 1 || strings.Contains(toSlice[0].(string), "\r") || strings.Contains(toSlice[0].(string), "\n") {
		t.Fatalf("expected CRLF-sanitized recipient, got %#v", toSlice)
	}
	if !strings.Contains(htmlBody, "&lt;InkPlay&gt;") {
		t.Fatalf("expected escaped app name in HTML body, got %q", htmlBody)
	}
	if !strings.Contains(textBody, "482913") {
		t.Fatalf("expected OTP code in text body")
	}
}

func TestResendMailerErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid api key", http.StatusUnauthorized)
	}))
	defer srv.Close()

	m := NewResend("re_bad", "Citadel <noreply@notify.example.com>", srv.Client())
	m.baseURL = srv.URL
	err := m.Send(context.Background(), Message{To: "u@example.com", Subject: "s", TextBody: "b"})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
}

func TestCloudflareMailerSend(t *testing.T) {
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	m := NewCloudflare("acct_1", "cf_tok", "Citadel <noreply@notify.example.com>", srv.Client())
	m.baseURL = srv.URL
	if err := m.Send(context.Background(), Message{To: "u@example.com", Subject: "Code", TextBody: "123456"}); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if gotPath != "/accounts/acct_1/email/sending/send" || gotAuth != "Bearer cf_tok" {
		t.Fatalf("unexpected request path=%q auth=%q", gotPath, gotAuth)
	}
}

func TestNewFromConfigDisabledFailsClosed(t *testing.T) {
	m, err := NewFromConfig(&config.Config{MailProvider: "disabled"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := m.Send(context.Background(), Message{To: "u@example.com", Subject: "s", TextBody: "t"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured, got %v", err)
	}
}

func TestBuildOTPMessageBrandingDefaultsAndOverrides(t *testing.T) {
	subDef, textDef, htmlDef := BuildOTPMessage("", "", "register", "123456", 10*time.Minute)
	if subDef != "[Citadel] 注册邮箱验证码" {
		t.Fatalf("expected default Citadel subject, got %q", subDef)
	}
	if !strings.Contains(textDef, "Citadel") || !strings.Contains(htmlDef, ">Citadel<") {
		t.Fatalf("expected default Citadel brand in bodies, got text=%q", textDef)
	}

	subCustom, textCustom, htmlCustom := BuildOTPMessage("ACME", "", "reset_password", "654321", 5*time.Minute)
	if subCustom != "[ACME] 密码重置验证码" {
		t.Fatalf("expected custom ACME subject, got %q", subCustom)
	}
	if !strings.Contains(textCustom, "ACME") || !strings.Contains(htmlCustom, ">ACME<") {
		t.Fatalf("expected ACME brand in reset bodies")
	}

	subEN, textEN, htmlEN := BuildOTPMessageLocalized("ACME", "InkPlay", "register", "998877", 10*time.Minute, "en")
	if subEN != "[ACME] Email Verification Code" {
		t.Fatalf("expected English subject, got %q", subEN)
	}
	if !strings.Contains(textEN, "One-time verification code: 998877") || !strings.Contains(htmlEN, `lang="en"`) {
		t.Fatalf("expected English OTP body, got text=%q", textEN)
	}
}

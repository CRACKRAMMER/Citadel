package turnstile

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCloudflareVerifierSuccessAndChecks(t *testing.T) {
	var gotSecret, gotResponse, gotRemoteIP string
	var respPayload siteverifyResponse

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		gotSecret = r.PostForm.Get("secret")
		gotResponse = r.PostForm.Get("response")
		gotRemoteIP = r.PostForm.Get("remoteip")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(respPayload)
	}))
	defer srv.Close()

	v := NewCloudflare("site_123", "sec_456", []string{"auth.example.com"}, srv.Client())
	v.verifyURL = srv.URL

	respPayload = siteverifyResponse{
		Success:  true,
		Hostname: "auth.example.com",
		Action:   "register_send_code",
	}
	if err := v.Verify(context.Background(), "tok_ok", "1.2.3.4", "register_send_code"); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if gotSecret != "sec_456" || gotResponse != "tok_ok" || gotRemoteIP != "1.2.3.4" {
		t.Fatalf("unexpected form fields secret=%q response=%q remoteip=%q", gotSecret, gotResponse, gotRemoteIP)
	}

	// Empty token rejected before network call
	if err := v.Verify(context.Background(), "", "1.2.3.4", "register_send_code"); !errors.Is(err, ErrTokenRequired) {
		t.Fatalf("expected ErrTokenRequired, got %v", err)
	}

	// Wrong action rejected
	if err := v.Verify(context.Background(), "tok_ok", "1.2.3.4", "password_reset_send_code"); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected action mismatch rejection, got %v", err)
	}

	// Wrong hostname rejected
	respPayload.Hostname = "evil.example.com"
	if err := v.Verify(context.Background(), "tok_ok", "1.2.3.4", "register_send_code"); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected hostname mismatch rejection, got %v", err)
	}
}

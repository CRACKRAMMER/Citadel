package mailer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/config"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
)

var (
	// ErrNotConfigured indicates no working transactional mailer is configured.
	ErrNotConfigured = errors.New("mail provider is not configured")
)

// Message represents a single outbound transactional email.
type Message struct {
	To       string
	Subject  string
	TextBody string
	HTMLBody string
}

// Mailer delivers outbound transactional emails such as OTP verification codes.
type Mailer interface {
	Provider() string
	Send(ctx context.Context, msg Message) error
}

// NewFromConfig constructs the configured Mailer implementation.
func NewFromConfig(cfg *config.Config) (Mailer, error) {
	if cfg == nil {
		return &DisabledMailer{}, nil
	}
	provider := strings.ToLower(strings.TrimSpace(cfg.MailProvider))
	switch provider {
	case "", "disabled":
		return &DisabledMailer{}, nil
	case "noop":
		return &NoopMailer{}, nil
	case "log":
		return &LogMailer{from: cfg.MailFrom}, nil
	case "resend":
		if strings.TrimSpace(cfg.ResendAPIKey) == "" {
			return nil, errors.New("RESEND_API_KEY is required when CITADEL_MAIL_PROVIDER=resend")
		}
		if strings.TrimSpace(cfg.MailFrom) == "" {
			return nil, errors.New("CITADEL_MAIL_FROM is required when CITADEL_MAIL_PROVIDER=resend")
		}
		return NewResend(cfg.ResendAPIKey, cfg.MailFrom, nil), nil
	case "cloudflare":
		if strings.TrimSpace(cfg.CFEmailAccountID) == "" || strings.TrimSpace(cfg.CFEmailAPIToken) == "" {
			return nil, errors.New("CF_EMAIL_ACCOUNT_ID and CF_EMAIL_API_TOKEN are required when CITADEL_MAIL_PROVIDER=cloudflare")
		}
		if strings.TrimSpace(cfg.MailFrom) == "" {
			return nil, errors.New("CITADEL_MAIL_FROM is required when CITADEL_MAIL_PROVIDER=cloudflare")
		}
		return NewCloudflare(cfg.CFEmailAccountID, cfg.CFEmailAPIToken, cfg.MailFrom, nil), nil
	case "smtp":
		if strings.TrimSpace(cfg.SMTPHost) == "" || strings.TrimSpace(cfg.MailFrom) == "" {
			return nil, errors.New("CITADEL_SMTP_HOST and CITADEL_MAIL_FROM are required when CITADEL_MAIL_PROVIDER=smtp")
		}
		return &SMTPMailer{
			host: cfg.SMTPHost,
			port: cfg.SMTPPort,
			user: cfg.SMTPUser,
			pass: cfg.SMTPPass,
			from: cfg.MailFrom,
		}, nil
	default:
		return nil, fmt.Errorf("unknown CITADEL_MAIL_PROVIDER %q", cfg.MailProvider)
	}
}

// BuildOTPMessage formats subject, plaintext, and escaped HTML email bodies for OTP flows in zh-CN.
func BuildOTPMessage(brandName, appName, purpose, code string, ttl time.Duration) (subject, textBody, htmlBody string) {
	return BuildOTPMessageLocalized(brandName, appName, purpose, code, ttl, "zh")
}

// BuildOTPMessageLocalized formats subject, plaintext, and escaped HTML email bodies in "zh" or "en".
func BuildOTPMessageLocalized(brandName, appName, purpose, code string, ttl time.Duration, lang string) (subject, textBody, htmlBody string) {
	brand := strings.TrimSpace(brandName)
	if brand == "" {
		brand = "Citadel"
	}
	target := strings.TrimSpace(appName)
	if target == "" {
		target = brand
	}
	minutes := int(ttl.Minutes())
	if minutes < 1 {
		minutes = 10
	}

	isEN := strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "en")

	var actionTitle, actionLead, htmlLang, validLine, ignoreLine string
	if isEN {
		htmlLang = "en"
		actionTitle = "Email Verification Code"
		actionLead = fmt.Sprintf("You are creating a unified %s account.", target)
		if purpose == "reset_password" {
			actionTitle = "Password Reset Code"
			actionLead = fmt.Sprintf("You requested a password reset for your %s account.", target)
		}
		subject = fmt.Sprintf("[%s] %s", brand, actionTitle)
		textBody = fmt.Sprintf(
			"%s\n\nOne-time verification code: %s\nValid for: %d minutes\n\nIf you did not request this, you can safely ignore this email. Never share this code with anyone.",
			actionLead, code, minutes,
		)
		validLine = fmt.Sprintf("This code is valid for <strong>%d minutes</strong> and can only be used once.", minutes)
		ignoreLine = "If you did not request this, you can safely ignore this email."
	} else {
		htmlLang = "zh-CN"
		actionTitle = "注册邮箱验证码"
		actionLead = fmt.Sprintf("你正在注册 %s 统一账号。", target)
		if purpose == "reset_password" {
			actionTitle = "密码重置验证码"
			actionLead = fmt.Sprintf("你正在重置 %s 账号密码。", target)
		}
		subject = fmt.Sprintf("[%s] %s", brand, actionTitle)
		textBody = fmt.Sprintf(
			"%s\n\n一次性验证码：%s\n有效期：%d 分钟\n\n如果这不是你的操作，请直接忽略本邮件，切勿将验证码泄露给他人。",
			actionLead, code, minutes,
		)
		validLine = fmt.Sprintf("验证码有效期为 <strong>%d 分钟</strong>，仅可使用一次。", minutes)
		ignoreLine = "如果这不是你的操作，请直接忽略此邮件。"
	}

	safeBrand := html.EscapeString(brand)
	safeLead := html.EscapeString(actionLead)
	safeTitle := html.EscapeString(actionTitle)
	safeCode := html.EscapeString(code)
	htmlBody = fmt.Sprintf(`<!doctype html>
<html lang="%s">
<body style="margin:0;padding:24px;background:#f4f5f7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#111827;">
  <div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:10px;padding:28px;">
    <div style="font-size:12px;font-weight:600;letter-spacing:0.08em;text-transform:uppercase;color:#6b7280;">%s</div>
    <h1 style="margin:10px 0 8px;font-size:20px;line-height:1.35;color:#111827;">%s</h1>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.6;color:#374151;">%s</p>
    <div style="margin:0 0 20px;padding:16px 20px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;text-align:center;">
      <span style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:30px;font-weight:700;letter-spacing:0.25em;color:#111827;">%s</span>
    </div>
    <p style="margin:0 0 8px;font-size:13px;line-height:1.6;color:#4b5563;">%s</p>
    <p style="margin:0;font-size:12px;line-height:1.5;color:#6b7280;">%s</p>
  </div>
</body>
</html>`, htmlLang, safeBrand, safeTitle, safeLead, safeCode, validLine, ignoreLine)
	return subject, textBody, htmlBody
}

// DisabledMailer fails closed when transactional mail delivery is not configured.
type DisabledMailer struct{}

func (d *DisabledMailer) Provider() string                      { return "disabled" }
func (d *DisabledMailer) Send(context.Context, Message) error { return ErrNotConfigured }

// NoopMailer discards outbound messages without error (explicit CITADEL_MAIL_PROVIDER=noop only).
type NoopMailer struct{}

func (n *NoopMailer) Provider() string                      { return "noop" }
func (n *NoopMailer) Send(context.Context, Message) error { return nil }

// LogMailer prints outbound messages for local development.
type LogMailer struct {
	from string
}

func (l *LogMailer) Provider() string { return "log" }
func (l *LogMailer) Send(_ context.Context, msg Message) error {
	log.Printf("[citadel-mail:log] from=%q to=%q subject=%q body=%q", l.from, msg.To, msg.Subject, msg.TextBody)
	return nil
}

// MemoryMailer captures outbound emails in memory for unit and integration tests.
type MemoryMailer struct {
	mu   sync.Mutex
	sent []Message
	err  error
}

func NewMemoryMailer() *MemoryMailer { return &MemoryMailer{} }
func (m *MemoryMailer) Provider() string { return "memory" }
func (m *MemoryMailer) SetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}
func (m *MemoryMailer) Send(_ context.Context, msg Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.sent = append(m.sent, msg)
	return nil
}
func (m *MemoryMailer) Sent() []Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Message, len(m.sent))
	copy(out, m.sent)
	return out
}

// ResendMailer sends transactional emails via Resend REST API.
type ResendMailer struct {
	apiKey  string
	from    string
	baseURL string
	client  *http.Client
}

func newNoRedirectHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		return &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cp := *client
	if cp.CheckRedirect == nil {
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &cp
}

// NewResend constructs a ResendMailer targeting https://api.resend.com by default.
func NewResend(apiKey, from string, client *http.Client) *ResendMailer {
	return &ResendMailer{
		apiKey:  strings.TrimSpace(apiKey),
		from:    crypto.SanitizeHeaderLine(from),
		baseURL: "https://api.resend.com",
		client:  newNoRedirectHTTPClient(client),
	}
}

func (r *ResendMailer) Provider() string { return "resend" }

func (r *ResendMailer) Send(ctx context.Context, msg Message) error {
	to := crypto.SanitizeHeaderLine(msg.To)
	subject := crypto.SanitizeHeaderLine(msg.Subject)
	if to == "" {
		return errors.New("recipient email is required")
	}
	payload := map[string]any{
		"from":    r.from,
		"to":      []string{to},
		"subject": subject,
		"text":    msg.TextBody,
		"html":    msg.HTMLBody,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(r.baseURL, "/") + "/emails"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("resend request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("resend status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// CloudflareMailer sends transactional emails via Cloudflare Email Sending REST API.
type CloudflareMailer struct {
	accountID string
	apiToken  string
	from      string
	baseURL   string
	client    *http.Client
}

// NewCloudflare constructs a CloudflareMailer targeting Cloudflare's API by default.
func NewCloudflare(accountID, apiToken, from string, client *http.Client) *CloudflareMailer {
	return &CloudflareMailer{
		accountID: strings.TrimSpace(accountID),
		apiToken:  strings.TrimSpace(apiToken),
		from:      crypto.SanitizeHeaderLine(from),
		baseURL:   "https://api.cloudflare.com/client/v4",
		client:    newNoRedirectHTTPClient(client),
	}
}

func (c *CloudflareMailer) Provider() string { return "cloudflare" }

func (c *CloudflareMailer) Send(ctx context.Context, msg Message) error {
	to := crypto.SanitizeHeaderLine(msg.To)
	subject := crypto.SanitizeHeaderLine(msg.Subject)
	if to == "" {
		return errors.New("recipient email is required")
	}
	payload := map[string]any{
		"from":    c.from,
		"to":      []string{to},
		"subject": subject,
		"text":    msg.TextBody,
		"html":    msg.HTMLBody,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/accounts/%s/email/sending/send", strings.TrimRight(c.baseURL, "/"), url.PathEscape(c.accountID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare email request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("cloudflare email status %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// SMTPMailer sends transactional emails via standard SMTP with bounded timeouts and TLS enforcement.
type SMTPMailer struct {
	host string
	port int
	user string
	pass string
	from string
}

func (s *SMTPMailer) Provider() string { return "smtp" }

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (s *SMTPMailer) Send(ctx context.Context, msg Message) error {
	to := crypto.SanitizeHeaderLine(msg.To)
	subject := crypto.SanitizeHeaderLine(msg.Subject)
	fromHeader := crypto.SanitizeHeaderLine(s.from)
	if to == "" {
		return errors.New("recipient email is required")
	}
	fromParsed, err := mail.ParseAddress(fromHeader)
	if err != nil {
		return fmt.Errorf("invalid CITADEL_MAIL_FROM: %w", err)
	}
	toParsed, err := mail.ParseAddress(to)
	if err != nil {
		return fmt.Errorf("invalid recipient email: %w", err)
	}
	port := s.port
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(s.host, fmt.Sprintf("%d", port))

	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	deadline, _ := dialCtx.Deadline()

	tlsCfg := &tls.Config{
		ServerName: s.host,
		MinVersion: tls.VersionTLS12,
	}

	var conn net.Conn
	if port == 465 {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 8 * time.Second},
			Config:    tlsCfg,
		}
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	} else {
		d := &net.Dialer{Timeout: 8 * time.Second}
		conn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial failed: %w", err)
	}
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client init failed: %w", err)
	}
	defer client.Close()

	if port != 465 {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp starttls failed: %w", err)
			}
		} else if !isLoopbackHost(s.host) {
			return errors.New("smtp server does not support STARTTLS")
		}
	}

	if s.user != "" {
		if err := client.Auth(smtp.PlainAuth("", s.user, s.pass, s.host)); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := client.Mail(fromParsed.Address); err != nil {
		return err
	}
	if err := client.Rcpt(toParsed.Address); err != nil {
		return err
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	encodedSubject := mime.QEncoding.Encode("utf-8", subject)
	var raw bytes.Buffer
	fmt.Fprintf(&raw, "From: %s\r\n", fromHeader)
	fmt.Fprintf(&raw, "To: %s\r\n", toParsed.Address)
	fmt.Fprintf(&raw, "Subject: %s\r\n", encodedSubject)
	raw.WriteString("MIME-Version: 1.0\r\n")
	raw.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	raw.WriteString(msg.TextBody)
	if _, err := wc.Write(raw.Bytes()); err != nil {
		_ = wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return client.Quit()
}

package turnstile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/config"
)

var (
	// ErrTokenRequired indicates the Turnstile widget token was missing.
	ErrTokenRequired = errors.New("turnstile verification token required")
	// ErrVerificationFailed indicates Cloudflare rejected or could not verify the Turnstile token.
	ErrVerificationFailed = errors.New("turnstile verification failed")
)

// Verifier validates Cloudflare Turnstile challenge responses.
type Verifier interface {
	Enabled() bool
	SiteKey() string
	Verify(ctx context.Context, token, remoteIP, expectedAction string) error
}

// NewFromConfig builds a Turnstile Verifier from runtime configuration.
// If neither SiteKey nor SecretKey is set, a DisabledVerifier is returned.
// If only one key is set, a failing verifier is returned so misconfiguration fails closed.
func NewFromConfig(cfg *config.Config) Verifier {
	if cfg == nil {
		return &DisabledVerifier{}
	}
	siteKey := strings.TrimSpace(cfg.TurnstileSiteKey)
	secretKey := strings.TrimSpace(cfg.TurnstileSecretKey)
	if siteKey == "" && secretKey == "" {
		return &DisabledVerifier{}
	}
	if siteKey == "" || secretKey == "" {
		return &misconfiguredVerifier{siteKey: siteKey}
	}
	return NewCloudflare(siteKey, secretKey, cfg.TurnstileHostnames, nil)
}

type DisabledVerifier struct{}

func (d *DisabledVerifier) Enabled() bool { return false }
func (d *DisabledVerifier) SiteKey() string { return "" }
func (d *DisabledVerifier) Verify(context.Context, string, string, string) error {
	return nil
}

type misconfiguredVerifier struct {
	siteKey string
}

func (m *misconfiguredVerifier) Enabled() bool { return true }
func (m *misconfiguredVerifier) SiteKey() string { return m.siteKey }
func (m *misconfiguredVerifier) Verify(context.Context, string, string, string) error {
	return fmt.Errorf("%w: incomplete turnstile key configuration", ErrVerificationFailed)
}

type siteverifyResponse struct {
	Success     bool     `json:"success"`
	ChallengeTS string   `json:"challenge_ts"`
	Hostname    string   `json:"hostname"`
	Action      string   `json:"action"`
	ErrorCodes  []string `json:"error-codes"`
}

// CloudflareVerifier verifies tokens against Cloudflare's canonical siteverify endpoint.
type CloudflareVerifier struct {
	siteKey          string
	secretKey        string
	allowedHostnames map[string]struct{}
	verifyURL        string
	client           *http.Client
}

// NewCloudflare constructs a CloudflareVerifier.
func NewCloudflare(siteKey, secretKey string, allowedHostnames []string, client *http.Client) *CloudflareVerifier {
	var httpClient *http.Client
	if client == nil {
		httpClient = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		cp := *client
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		httpClient = &cp
	}
	hosts := make(map[string]struct{}, len(allowedHostnames))
	for _, h := range allowedHostnames {
		if norm := strings.ToLower(strings.TrimSpace(h)); norm != "" {
			hosts[norm] = struct{}{}
		}
	}
	return &CloudflareVerifier{
		siteKey:          strings.TrimSpace(siteKey),
		secretKey:        strings.TrimSpace(secretKey),
		allowedHostnames: hosts,
		verifyURL:        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
		client:           httpClient,
	}
}

func (c *CloudflareVerifier) Enabled() bool   { return true }
func (c *CloudflareVerifier) SiteKey() string { return c.siteKey }

func (c *CloudflareVerifier) Verify(ctx context.Context, token, remoteIP, expectedAction string) error {
	if len(c.allowedHostnames) == 0 {
		return fmt.Errorf("%w: no allowed turnstile hostnames configured", ErrVerificationFailed)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return ErrTokenRequired
	}
	if len(token) > 2048 {
		return fmt.Errorf("%w: token too long", ErrVerificationFailed)
	}

	form := url.Values{}
	form.Set("secret", c.secretKey)
	form.Set("response", token)
	if ip := strings.TrimSpace(remoteIP); ip != "" {
		form.Set("remoteip", ip)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: build request: %v", ErrVerificationFailed, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: upstream error: %v", ErrVerificationFailed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%w: status %d", ErrVerificationFailed, resp.StatusCode)
	}

	var parsed siteverifyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&parsed); err != nil {
		return fmt.Errorf("%w: invalid response: %v", ErrVerificationFailed, err)
	}
	if !parsed.Success {
		return fmt.Errorf("%w: %s", ErrVerificationFailed, strings.Join(parsed.ErrorCodes, ","))
	}
	if expectedAction != "" && parsed.Action != expectedAction {
		return fmt.Errorf("%w: action mismatch %q", ErrVerificationFailed, parsed.Action)
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname))
	if _, ok := c.allowedHostnames[host]; !ok {
		return fmt.Errorf("%w: hostname mismatch %q", ErrVerificationFailed, parsed.Hostname)
	}
	return nil
}

// MockVerifier is a test double implementing Verifier.
type MockVerifier struct {
	mu           sync.Mutex
	SiteKeyValue string
	Err          error
	Calls        []MockCall
}

// MockCall records a Turnstile verification invocation.
type MockCall struct {
	Token          string
	RemoteIP       string
	ExpectedAction string
}

func (m *MockVerifier) Enabled() bool { return true }
func (m *MockVerifier) SiteKey() string {
	if m.SiteKeyValue != "" {
		return m.SiteKeyValue
	}
	return "1x00000000000000000000AA"
}
func (m *MockVerifier) Verify(_ context.Context, token, remoteIP, expectedAction string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls = append(m.Calls, MockCall{Token: token, RemoteIP: remoteIP, ExpectedAction: expectedAction})
	if m.Err != nil {
		return m.Err
	}
	if strings.TrimSpace(token) == "" {
		return ErrTokenRequired
	}
	return nil
}

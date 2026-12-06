package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/brandassets"
	"github.com/CRACKRAMMER/Citadel/internal/config"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/mailer"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/CRACKRAMMER/Citadel/internal/turnstile"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
)

type ctxKey string

const principalCtxKey ctxKey = "citadel_principal"

const (
	defaultMaxBodyBytes  int64 = 64 << 10 // 64 KiB for auth/API endpoints
	registerMaxBodyBytes int64 = 1 << 20  // 1 MiB for app manifest registration
)

type healthProbeResult struct {
	Status    string    `json:"health_status"` // "healthy", "unhealthy", "unknown"
	CheckedAt time.Time `json:"checked_at"`
}

type Server struct {
	cfg               *config.Config
	store             store.Store
	auth              *auth.Service
	mailer            mailer.Mailer
	turnstile         turnstile.Verifier
	distFS            fs.FS
	renderedIndexHTML []byte
	cspHeader         string
	router            *chi.Mux
	httpClient        *http.Client

	healthMu       sync.Mutex
	healthCache    map[string]healthProbeResult
	healthInFlight map[string]chan struct{}
}

// Option customizes optional Server dependencies (used for wiring and tests).
type Option func(*Server)

// WithMailer overrides the transactional Mailer used for email OTP verification.
func WithMailer(m mailer.Mailer) Option {
	return func(s *Server) {
		if m != nil {
			s.mailer = m
		}
	}
}

// WithTurnstile overrides the Turnstile verifier.
func WithTurnstile(v turnstile.Verifier) Option {
	return func(s *Server) {
		if v != nil {
			s.turnstile = v
		}
	}
}

func isBlockedProbeAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	// Block cloud metadata / link-local, multicast, and unspecified addresses.
	// Loopback and RFC1918 private addresses are intentionally allowed for local/Docker downstream health checks.
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	return false
}

func newSafeProbeHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 1200 * time.Millisecond,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return errors.New("invalid health probe target IP")
			}
			if isBlockedProbeAddr(addr) {
				return errors.New("health probe target address blocked")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: 1500 * time.Millisecond,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			MaxIdleConns:        16,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 1500 * time.Millisecond,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func New(cfg *config.Config, st store.Store, authSvc *auth.Service, distFS fs.FS, opts ...Option) *Server {
	m, err := mailer.NewFromConfig(cfg)
	if err != nil {
		m = &mailer.DisabledMailer{}
	}
	s := &Server{
		cfg:            cfg,
		store:          st,
		auth:           authSvc,
		mailer:         m,
		turnstile:      turnstile.NewFromConfig(cfg),
		distFS:         distFS,
		router:         chi.NewRouter(),
		httpClient:     newSafeProbeHTTPClient(),
		healthCache:    make(map[string]healthProbeResult),
		healthInFlight: make(map[string]chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.renderedIndexHTML = s.buildSPAIndexHTML()
	s.cspHeader = s.buildCSPHeader()
	s.routes()
	return s
}

var inlineScriptTagRe = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

func (s *Server) buildCSPHeader() string {
	scriptParts := []string{"'self'"}
	if len(s.renderedIndexHTML) > 0 {
		for _, m := range inlineScriptTagRe.FindAllSubmatch(s.renderedIndexHTML, -1) {
			if len(m) < 2 || len(m[1]) == 0 {
				continue
			}
			sum := sha256.Sum256(m[1])
			scriptParts = append(scriptParts, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		}
	}
	frameSrc := "'none'"
	connectSrc := "'self'"
	if s.turnstile != nil && s.turnstile.Enabled() {
		scriptParts = append(scriptParts, "https://challenges.cloudflare.com")
		frameSrc = "https://challenges.cloudflare.com"
		connectSrc = "'self' https://challenges.cloudflare.com"
	}
	return strings.Join([]string{
		"default-src 'self'",
		"base-uri 'self'",
		"object-src 'none'",
		"frame-ancestors 'none'",
		"form-action 'self'",
		"script-src " + strings.Join(scriptParts, " "),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: https:",
		"font-src 'self' data:",
		"connect-src " + connectSrc,
		"frame-src " + frameSrc,
	}, "; ")
}

func (s *Server) brandName() string {
	return s.cfg.EffectiveBrandName()
}

func (s *Server) Handler() http.Handler {
	return s.router
}

func (s *Server) routes() {
	r := s.router
	r.Use(middleware.Recoverer)
	r.Use(s.bodyLimitMiddleware)
	r.Use(s.securityHeadersMiddleware)

	// Health check
	r.Get("/healthz", s.handleHealthz)

	// Internal contract APIs (PROTOCOL.md sections 4.1 - 4.4)
	r.Post("/internal/v1/apps/register", s.withInternalAuth(s.handleInternalAppRegister))
	r.Get("/internal/v1/auth/verify", s.handleInternalAuthVerify)
	r.Post("/internal/v1/auth/introspect", s.withInternalAuth(s.handleInternalAuthIntrospect))
	r.Post("/internal/v1/oauth/token", s.withInternalAuth(s.handleInternalOAuthToken))
	r.Post("/internal/v1/auth/register/send-code", s.withInternalAuth(s.handleInternalRegisterSendCode))
	r.Post("/internal/v1/auth/register/verify", s.withInternalAuth(s.handleInternalRegisterVerify))

	// Public OAuth2 + PKCE routes & public branding / shared brand icon assets (with dynamic CORS)
	r.Get("/oauth/authorize", s.handleOAuthAuthorize)
	r.With(s.withOAuthCORS).Handle("/oauth/token", http.HandlerFunc(s.handleOAuthToken))
	r.With(s.withOAuthCORS).Handle("/oauth/revoke", http.HandlerFunc(s.handleOAuthRevoke))
	r.With(s.withOAuthCORS).Handle("/api/v1/oauth/userinfo", http.HandlerFunc(s.handleOAuthUserinfo))
	r.With(s.withOAuthCORS).Handle("/api/v1/public/branding", http.HandlerFunc(s.handlePublicBranding))
	r.With(s.withOAuthCORS).Handle("/api/v1/public/apps", http.HandlerFunc(s.handlePublicApps))
	r.With(s.withOAuthCORS).Handle("/brand/icon.svg", http.HandlerFunc(s.handleBrandIconSVG))
	r.With(s.withOAuthCORS).Handle("/brand/icon-mono.svg", http.HandlerFunc(s.handleBrandIconMonoSVG))
	r.With(s.withOAuthCORS).Handle("/favicon.svg", http.HandlerFunc(s.handleFaviconSVG))
	r.Get("/oauth/logout", s.handleOAuthLogout)
	r.Post("/oauth/logout", s.handleOAuthLogout)

	// Citadel Console APIs
	r.Route("/api/v1", func(api chi.Router) {
		api.Use(noStoreMiddleware)
		api.Get("/auth/me", s.handleAuthMe)
		api.Get("/auth/register/context", s.handleAuthRegisterContext)
		api.Get("/auth/password-reset/context", s.handleAuthPasswordResetContext)

		// Pre-auth JSON POST routes enforce same-origin + JSON Content-Type to prevent login/registration CSRF.
		api.Group(func(pre chi.Router) {
			pre.Use(s.requireSameOriginJSON)
			pre.Post("/auth/login", s.handleAuthLogin)
			pre.Post("/auth/mfa/verify", s.handleAuthMFAVerify)
			pre.Post("/auth/register/send-code", s.handleAuthRegisterSendCode)
			pre.Post("/auth/register/verify", s.handleAuthRegisterVerify)
			pre.Post("/auth/password-reset/send-code", s.handleAuthPasswordResetSendCode)
			pre.Post("/auth/password-reset/confirm", s.handleAuthPasswordResetConfirm)
			pre.Post("/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
			pre.Post("/auth/passkey/login/finish", s.handlePasskeyLoginFinish)
		})

		api.With(s.withSessionAuth(true)).Post("/auth/logout", s.handleAuthLogout)

		api.With(s.withSessionAuth(false)).Get("/launcher", s.handleLauncher)

		// Personal Security Center
		api.Group(func(sec chi.Router) {
			sec.Use(s.withSessionAuth(true))
			sec.Post("/security/password", s.handleSecurityPassword)
			sec.Post("/security/totp/setup", s.handleSecurityTOTPSetup)
			sec.Post("/security/totp/enable", s.handleSecurityTOTPEnable)
			sec.Post("/security/totp/recovery-codes", s.handleSecurityTOTPRecoveryCodes)
			sec.Post("/security/totp/disable", s.handleSecurityTOTPDisable)

			sec.Get("/security/passkeys", s.handleSecurityPasskeyList)
			sec.Post("/security/passkeys/register/begin", s.handleSecurityPasskeyRegBegin)
			sec.Post("/security/passkeys/register/finish", s.handleSecurityPasskeyRegFinish)
			sec.Delete("/security/passkeys/{id}", s.handleSecurityPasskeyDelete)

			sec.Get("/security/sessions", s.handleSecuritySessionsList)
			sec.Delete("/security/sessions/{id}", s.handleSecuritySessionDelete)
			sec.Post("/security/sessions/revoke-others", s.handleSecuritySessionsRevokeOthers)

			sec.Get("/security/pats", s.handleSecurityPATList)
			sec.Post("/security/pats", s.handleSecurityPATCreate)
			sec.Delete("/security/pats/{id}", s.handleSecurityPATRevoke)
		})

		// Admin & SuperAdmin Management APIs
		api.Group(func(adm chi.Router) {
			adm.Use(s.withSessionAuth(true))
			adm.Use(s.withAdminRole)

			adm.Get("/admin/users", s.handleAdminListUsers)
			adm.Post("/admin/users", s.handleAdminCreateUser)
			adm.Patch("/admin/users/{id}", s.handleAdminUpdateUser)
			adm.Post("/admin/users/{id}/reset-password", s.handleAdminResetUserPassword)
			adm.Put("/admin/users/{id}/grants/{appID}", s.handleAdminUpsertGrant)

			adm.Get("/admin/apps", s.handleAdminListApps)
			adm.Patch("/admin/apps/{appID}/policy", s.handleAdminUpdateAppPolicy)
			adm.Patch("/admin/apps/{appID}/portal", s.handleAdminUpdateAppPortal)
			adm.Get("/admin/settings/app-defaults", s.handleAdminGetAppDefaults)
			adm.Put("/admin/settings/app-defaults", s.handleAdminUpdateAppDefaults)

			adm.Get("/admin/audit-logs", s.handleAdminAuditLogs)
		})
	})

	// Embedded frontend assets & SPA routes
	r.Handle("/assets/*", s.handleAssets())
	r.Get("/forbidden", s.handleForbiddenSPA)
	r.NotFound(s.handleSPAFallback)
}

func (s *Server) bodyLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			limit := defaultMaxBodyBytes
			if r.URL.Path == "/internal/v1/apps/register" {
				limit = registerMaxBodyBytes
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireSameOriginJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				if !s.auth.IsAllowedSelfOrigin(origin, r) {
					writeError(w, http.StatusForbidden, "origin_forbidden", "cross-origin request rejected")
					return
				}
			}
			if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "origin_forbidden", "cross-site request rejected")
				return
			}
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if ct != "" {
				if !strings.HasPrefix(ct, "application/json") {
					writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
					return
				}
			} else if r.ContentLength > 0 {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if s.cspHeader != "" {
			w.Header().Set("Content-Security-Policy", s.cspHeader)
		}
		if s.cfg != nil && s.cfg.IsSecureCookie() {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func noStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withInternalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.InternalSecret == "" {
			writeError(w, http.StatusServiceUnavailable, "internal_secret_unconfigured", "internal authentication secret not configured")
			return
		}
		tok := extractBearerToken(r.Header.Get("Authorization"))
		if !crypto.ConstantTimeEqual(tok, s.cfg.InternalSecret) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid internal secret")
			return
		}
		next(w, r)
	}
}

func (s *Server) withSessionAuth(requireCSRF bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, err := s.auth.AuthenticateSession(r.Context(), r)
			if err != nil {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			if requireCSRF && !s.auth.VerifyCSRF(r, p) {
				writeError(w, http.StatusForbidden, "csrf_failed", "invalid or missing CSRF token")
				return
			}
			ctx := context.WithValue(r.Context(), principalCtxKey, p)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func (s *Server) withAdminRole(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := principalFromContext(r.Context())
		if p == nil || p.User == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if p.User.GlobalRole != store.GlobalRoleSuperAdmin && p.User.GlobalRole != store.GlobalRoleAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "admin privilege required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

var tauriWebViewOrigins = map[string]struct{}{
	"tauri://localhost":       {},
	"http://tauri.localhost":  {},
	"https://tauri.localhost": {},
}

func (s *Server) withOAuthCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" && s.isAllowedCORSOrigin(r.Context(), origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Citadel-Lang")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedCORSOrigin(ctx context.Context, origin string) bool {
	norm := config.NormalizeOrigin(origin)
	if norm == "" {
		return false
	}

	// Operator-configured extra CORS origins (for desktop/mobile/custom clients)
	for _, extra := range s.cfg.CORSExtraOrigins {
		if norm == config.NormalizeOrigin(strings.TrimRight(extra, "/")) {
			return true
		}
	}

	ou, err := url.Parse(norm)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(ou.Scheme)
	_, isTauriOrigin := tauriWebViewOrigins[norm]
	if scheme != "http" && scheme != "https" && !isTauriOrigin {
		return false
	}

	if scheme == "http" || scheme == "https" {
		if pu, err := url.Parse(s.cfg.PublicURL); err == nil && pu.Scheme != "" && pu.Host != "" {
			if norm == strings.ToLower(pu.Scheme+"://"+pu.Host) {
				return true
			}
		}
	}

	apps, err := s.store.ListApps(ctx)
	if err != nil {
		return false
	}
	hasNativeOrLoopbackClient := false
	for _, a := range apps {
		candidates := append([]string{a.PublicURL, a.APIOrigin}, a.OAuthRedirectURIs...)
		for _, c := range candidates {
			if c == "" {
				continue
			}
			if cu, err := url.Parse(c); err == nil && (cu.Scheme == "http" || cu.Scheme == "https") && cu.Host != "" {
				if norm == strings.ToLower(cu.Scheme+"://"+cu.Host) {
					return true
				}
			}
		}
		if !hasNativeOrLoopbackClient {
			for _, uri := range a.OAuthRedirectURIs {
				if isNativeOrLoopbackRedirectURI(uri) {
					hasNativeOrLoopbackClient = true
					break
				}
			}
		}
	}
	if isTauriOrigin && hasNativeOrLoopbackClient {
		return true
	}
	return false
}

func isNativeOrLoopbackRedirectURI(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		switch scheme {
		case "javascript", "data", "vbscript", "file", "blob", "about", "mailto", "tel", "sms", "ftp":
			return false
		default:
			return u.Host != "" || u.Opaque != "" || u.Path != ""
		}
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func principalFromContext(ctx context.Context) *auth.Principal {
	p, _ := ctx.Value(principalCtxKey).(*auth.Principal)
	return p
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":    "degraded",
			"db":        "error",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return
	}
	count, err := s.store.CountApps(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":    "degraded",
			"db":        "error",
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"db":              "ok",
		"registered_apps": count,
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAssets() http.Handler {
	if s.distFS == nil {
		return http.NotFoundHandler()
	}
	sub, err := fs.Sub(s.distFS, "dist/assets")
	if err != nil {
		return http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, "/assets/")
		cleaned := strings.TrimPrefix(path.Clean("/"+rel), "/")
		if cleaned == "" || cleaned == "." || strings.Contains(cleaned, "..") {
			http.NotFound(w, r)
			return
		}
		f, err := sub.Open(cleaned)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		rs, ok := f.(io.ReadSeeker)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if ct := mime.TypeByExtension(filepath.Ext(cleaned)); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		http.ServeContent(w, r, info.Name(), info.ModTime(), rs)
	})
}

func (s *Server) handleForbiddenSPA(w http.ResponseWriter, r *http.Request) {
	s.serveSPAIndex(w, http.StatusForbidden)
}

func (s *Server) handleSPAFallback(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/internal/") || strings.HasPrefix(r.URL.Path, "/oauth/") {
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
		return
	}
	s.serveSPAIndex(w, http.StatusOK)
}

func (s *Server) handlePublicBranding(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeJSON(w, http.StatusOK, s.cfg.PublicBranding())
}

type publicAppSummary struct {
	AppID       string               `json:"app_id"`
	Name        string               `json:"name"`
	Description string               `json:"description,omitempty"`
	IconURL     string               `json:"icon_url,omitempty"`
	PublicURL   string               `json:"public_url"`
	SortOrder   int                  `json:"sort_order"`
	PublicMeta  *store.AppPublicMeta `json:"public_meta,omitempty"`
}

// handlePublicApps returns a sanitized public catalog of registered apps that are marked public_visible
// and expose a valid public_url. Internal topology fields (admin_path, upstream_url, health_url,
// oauth_client_id, policies) are never exposed.
func (s *Server) handlePublicApps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
		return
	}
	apps, err := s.store.ListApps(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list_apps_failed", "failed to list public applications")
		return
	}
	out := make([]publicAppSummary, 0, len(apps))
	for _, a := range apps {
		if !a.IsPublicVisible() {
			continue
		}
		pub := strings.TrimSpace(a.PublicURL)
		if pub == "" {
			continue
		}
		pu, err := url.Parse(pub)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			continue
		}
		summary := publicAppSummary{
			AppID:       a.AppID,
			Name:        a.Name,
			Description: a.Description,
			IconURL:     config.SanitizeBrandLogoURL(a.IconURL),
			PublicURL:   pub,
			SortOrder:   a.PublicSortOrder,
		}
		if !a.PublicMeta.IsEmpty() {
			m := a.PublicMeta
			summary.PublicMeta = &m
		}
		out = append(out, summary)
	}
	w.Header().Set("Cache-Control", "public, max-age=60")
	writeJSON(w, http.StatusOK, map[string]any{
		"apps": out,
	})
}

func (s *Server) serveSVGAsset(w http.ResponseWriter, r *http.Request, body string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET is supported")
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(body))
}

func (s *Server) handleBrandIconSVG(w http.ResponseWriter, r *http.Request) {
	s.serveSVGAsset(w, r, brandassets.OrbitalRingIconSVG)
}

func (s *Server) handleBrandIconMonoSVG(w http.ResponseWriter, r *http.Request) {
	s.serveSVGAsset(w, r, brandassets.OrbitalRingMonoSVG)
}

func (s *Server) handleFaviconSVG(w http.ResponseWriter, r *http.Request) {
	s.serveSVGAsset(w, r, brandassets.OrbitalRingFaviconSVG)
}

// resolveRequestLang detects "en" or "zh" from ?lang, X-Citadel-Lang, or Accept-Language (defaulting to "zh").
func resolveRequestLang(r *http.Request) string {
	if r == nil {
		return "zh"
	}
	for _, raw := range []string{r.URL.Query().Get("lang"), r.Header.Get("X-Citadel-Lang")} {
		v := strings.ToLower(strings.TrimSpace(raw))
		if strings.HasPrefix(v, "en") {
			return "en"
		}
		if strings.HasPrefix(v, "zh") {
			return "zh"
		}
	}
	al := strings.ToLower(r.Header.Get("Accept-Language"))
	if al != "" {
		for _, part := range strings.Split(al, ",") {
			tag := strings.TrimSpace(strings.Split(part, ";")[0])
			if strings.HasPrefix(tag, "zh") {
				return "zh"
			}
			if strings.HasPrefix(tag, "en") {
				return "en"
			}
		}
	}
	return "zh"
}

func (s *Server) buildSPAIndexHTML() []byte {
	if s.distFS == nil {
		return nil
	}
	raw, err := fs.ReadFile(s.distFS, "dist/index.html")
	if err != nil {
		return nil
	}
	branding := s.cfg.PublicBranding()
	doc := string(raw)
	safeTitle := "<title>" + html.EscapeString(branding.Name) + " · 统一身份与权限中心</title>"
	doc = strings.Replace(doc, "<title>Citadel · 统一身份与权限中心</title>", safeTitle, 1)
	if branding.DefaultBackground != "" {
		safeBg := `data-citadel-bg="` + html.EscapeString(branding.DefaultBackground) + `"`
		doc = strings.Replace(doc, `data-citadel-bg="minimal"`, safeBg, 1)
	}
	if branding.FaviconURL != "" {
		safeFav := `<link rel="icon" type="image/svg+xml" href="` + html.EscapeString(branding.FaviconURL) + `" />`
		doc = strings.Replace(doc, `<link rel="icon" type="image/svg+xml" href="/favicon.svg" />`, safeFav, 1)
	}

	if payload, err := json.Marshal(branding); err == nil {
		safeJSON := strings.ReplaceAll(string(payload), "\u2028", `\u2028`)
		safeJSON = strings.ReplaceAll(safeJSON, "\u2029", `\u2029`)
		tag := `<script id="citadel-branding" type="application/json">` + safeJSON + `</script>`
		if idx := strings.Index(doc, "</head>"); idx >= 0 {
			doc = doc[:idx] + "    " + tag + "\n  " + doc[idx:]
		}
	}
	return []byte(doc)
}

func (s *Server) serveSPAIndex(w http.ResponseWriter, status int) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	if len(s.renderedIndexHTML) > 0 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(s.renderedIndexHTML)
		return
	}
	safeBrand := html.EscapeString(s.brandName())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if status == http.StatusForbidden {
		_, _ = w.Write([]byte("<!doctype html><html><body><h1>403 Forbidden</h1><p>Insufficient permissions.</p><a href=\"/\">Return to " + safeBrand + "</a></body></html>"))
		return
	}
	_, _ = w.Write([]byte("<!doctype html><html><body><h1>" + safeBrand + "</h1><p>Frontend assets not built.</p></body></html>"))
}

func (s *Server) probeAppHealth(ctx context.Context, app store.App) string {
	healthURL := strings.TrimSpace(app.HealthURL)
	if healthURL == "" {
		return "unknown"
	}
	now := time.Now().UTC()
	s.healthMu.Lock()
	if len(s.healthCache) > 256 {
		for k, v := range s.healthCache {
			if now.Sub(v.CheckedAt) > 5*time.Minute {
				delete(s.healthCache, k)
			}
		}
	}
	if cached, ok := s.healthCache[app.AppID]; ok && now.Sub(cached.CheckedAt) < 15*time.Second {
		s.healthMu.Unlock()
		return cached.Status
	}
	if ch, running := s.healthInFlight[app.AppID]; running {
		s.healthMu.Unlock()
		select {
		case <-ch:
			s.healthMu.Lock()
			cached := s.healthCache[app.AppID]
			s.healthMu.Unlock()
			if cached.Status != "" {
				return cached.Status
			}
			return "unknown"
		case <-ctx.Done():
			return "unknown"
		}
	}
	done := make(chan struct{})
	s.healthInFlight[app.AppID] = done
	s.healthMu.Unlock()

	defer func() {
		s.healthMu.Lock()
		delete(s.healthInFlight, app.AppID)
		close(done)
		s.healthMu.Unlock()
	}()

	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, healthURL, nil)
	status := "unhealthy"
	if err == nil {
		resp, err := s.httpClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				status = "healthy"
			}
		}
	}

	s.healthMu.Lock()
	s.healthCache[app.AppID] = healthProbeResult{Status: status, CheckedAt: time.Now().UTC()}
	s.healthMu.Unlock()
	return status
}

func writeInternalError(w http.ResponseWriter, code, publicMsg string, err error) {
	if err != nil {
		log.Printf("citadel internal error [%s]: %v", code, err)
	}
	writeError(w, http.StatusInternalServerError, code, publicMsg)
}

func truncateAuditStr(s string, maxRunes int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func (s *Server) recordAudit(ctx context.Context, r *http.Request, actor *store.User, action, targetAppID string, targetUserID *uuid.UUID, meta map[string]any) {
	var actorID *uuid.UUID
	actorEmail := ""
	if actor != nil {
		id := actor.ID
		actorID = &id
		actorEmail = actor.Email
	}
	rawMeta, _ := json.Marshal(meta)
	if len(rawMeta) == 0 {
		rawMeta = []byte("{}")
	}
	_ = s.store.CreateAuditLog(ctx, store.AuditLog{
		ActorID:      actorID,
		ActorEmail:   actorEmail,
		Action:       action,
		TargetAppID:  targetAppID,
		TargetUserID: targetUserID,
		IPHash:       s.auth.ClientIPHash(r),
		Metadata:     rawMeta,
		CreatedAt:    time.Now().UTC(),
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error":   code,
		"message": message,
	})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func decodeJSONPermissive(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(dst)
}

func extractBearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) < 8 || !strings.EqualFold(header[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

func isLoopbackOrPrivatePeer(r *http.Request) bool {
	if r == nil {
		return false
	}
	// Never trust external requests proxied via Cloudflare/public gateway unless internal secret is supplied
	if strings.TrimSpace(r.Header.Get("CF-Connecting-IP")) != "" || strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" {
		return false
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/config"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const SessionCookieName = "citadel_sid"

var (
	ErrUnauthorized       = errors.New("authentication required")
	ErrForbidden          = errors.New("insufficient permissions")
	ErrInvalidMFACode     = errors.New("invalid verification or recovery code")
	ErrTOTPAlreadyEnabled = errors.New("totp is already enabled")
)

const (
	maxInMemoryChallenges = 4096
	maxMFAChallengeTries  = 5
	maxRateLimitBuckets   = 16384
)

type AppAccess struct {
	AllowLogin  bool
	AllowAdmin  bool
	AppRole     string
	Permissions []string
}

type LoginOutcome struct {
	MFARequired bool
	MFAToken    string
	User        store.User
	Session     store.Session
	CookieToken string
}

type Principal struct {
	User        *store.User
	AuthKind    string // "session", "pat", "oauth"
	Session     *store.Session
	PAT         *store.PersonalAccessToken
	OAuthToken  *store.OAuthToken
	TokenScopes []string
}

type mfaPending struct {
	UserID    uuid.UUID
	Attempts  int
	ExpiresAt time.Time
}

type passkeyCeremony struct {
	UserID    uuid.UUID
	Label     string
	Session   webauthn.SessionData
	ExpiresAt time.Time
}

type rateEntry struct {
	count int
	reset time.Time
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]rateEntry
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{buckets: make(map[string]rateEntry)}
}

func (rl *RateLimiter) Allow(key string, limit int, window time.Duration) bool {
	now := time.Now().UTC()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if len(rl.buckets) > 2048 {
		for k, v := range rl.buckets {
			if now.After(v.reset) {
				delete(rl.buckets, k)
			}
		}
	}
	e, ok := rl.buckets[key]
	if !ok || now.After(e.reset) {
		if !ok && len(rl.buckets) >= maxRateLimitBuckets {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range rl.buckets {
				if oldestKey == "" || v.reset.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.reset
				}
			}
			if oldestKey != "" {
				delete(rl.buckets, oldestKey)
			}
		}
		rl.buckets[key] = rateEntry{count: 1, reset: now.Add(window)}
		return true
	}
	if e.count >= limit {
		return false
	}
	e.count++
	rl.buckets[key] = e
	return true
}

type Service struct {
	cfg   *config.Config
	store store.Store

	mu            sync.Mutex
	mfaChallenges map[string]mfaPending
	totpUsed      map[string]time.Time
	regSessions   map[string]passkeyCeremony
	loginSessions map[string]passkeyCeremony
	rateLimiter   *RateLimiter
}

func NewService(cfg *config.Config, st store.Store) *Service {
	return &Service{
		cfg:           cfg,
		store:         st,
		mfaChallenges: make(map[string]mfaPending),
		totpUsed:      make(map[string]time.Time),
		regSessions:   make(map[string]passkeyCeremony),
		loginSessions: make(map[string]passkeyCeremony),
		rateLimiter:   NewRateLimiter(),
	}
}

func (s *Service) Store() store.Store {
	return s.store
}

func (s *Service) Config() *config.Config {
	return s.cfg
}

func parseSingleIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func (s *Service) ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	peerHost := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(peerHost); err == nil && host != "" {
		peerHost = host
	}
	peerIP := net.ParseIP(peerHost)
	trustedProxy := peerIP != nil && (peerIP.IsLoopback() || peerIP.IsPrivate())

	if trustedProxy {
		if s.cfg != nil && s.cfg.TrustedIPHeader != "" {
			if ip := parseSingleIP(r.Header.Get(s.cfg.TrustedIPHeader)); ip != "" {
				return ip
			}
		}
		if ip := parseSingleIP(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if ip := parseSingleIP(parts[i]); ip != "" {
					return ip
				}
			}
		}
	}
	if peerIP != nil {
		return peerIP.String()
	}
	return peerHost
}

func (s *Service) ClientIPHash(r *http.Request) string {
	if r == nil {
		return ""
	}
	return crypto.DailyRotatingHash(s.cfg.SessionSecret, "ip", s.ClientIP(r), time.Now().UTC())
}

func (s *Service) AllowRate(bucket, subject string, limit int, window time.Duration) bool {
	return s.rateLimiter.Allow(bucket+":"+subject, limit, window)
}

func (s *Service) cleanupExpiredLocked() {
	now := time.Now().UTC()
	for k, v := range s.mfaChallenges {
		if now.After(v.ExpiresAt) {
			delete(s.mfaChallenges, k)
		}
	}
	for k, exp := range s.totpUsed {
		if now.After(exp) {
			delete(s.totpUsed, k)
		}
	}
	for k, v := range s.regSessions {
		if now.After(v.ExpiresAt) {
			delete(s.regSessions, k)
		}
	}
	for k, v := range s.loginSessions {
		if now.After(v.ExpiresAt) {
			delete(s.loginSessions, k)
		}
	}
}

// validateAndConsumeTOTP validates a 6-digit TOTP code and prevents single-window replay.
func (s *Service) validateAndConsumeTOTP(userID uuid.UUID, secret, code string) bool {
	trimmed := strings.TrimSpace(code)
	if !totp.Validate(trimmed, secret) {
		return false
	}
	key := userID.String() + ":" + crypto.HashToken(trimmed)
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, used := s.totpUsed[key]; used && now.Before(exp) {
		return false
	}
	if len(s.totpUsed) >= maxInMemoryChallenges {
		s.cleanupExpiredLocked()
		if len(s.totpUsed) >= maxInMemoryChallenges {
			var oldestKey string
			var oldestTime time.Time
			for k, t := range s.totpUsed {
				if oldestKey == "" || t.Before(oldestTime) {
					oldestKey = k
					oldestTime = t
				}
			}
			if oldestKey != "" {
				delete(s.totpUsed, oldestKey)
			}
		}
	}
	s.totpUsed[key] = now.Add(90 * time.Second)
	return true
}

func evictOldestMFA(m map[string]mfaPending) {
	if len(m) < maxInMemoryChallenges {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, v := range m {
		if oldestKey == "" || v.ExpiresAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.ExpiresAt
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

func evictOldestCeremony(m map[string]passkeyCeremony) {
	if len(m) < maxInMemoryChallenges {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, v := range m {
		if oldestKey == "" || v.ExpiresAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.ExpiresAt
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

// LoginWithPassword verifies credentials and returns either an MFA challenge or a completed session.
func (s *Service) LoginWithPassword(ctx context.Context, email, password string, r *http.Request) (*LoginOutcome, error) {
	u, err := s.store.GetUserByEmail(ctx, strings.TrimSpace(email))
	if err != nil || u == nil || u.Disabled {
		crypto.DummyVerifyPassword(password)
		return nil, ErrUnauthorized
	}
	ok, err := crypto.VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		return nil, ErrUnauthorized
	}

	totpRec, err := s.store.GetTOTP(ctx, u.ID)
	if err == nil && totpRec != nil && totpRec.Enabled {
		mfaTok, _, _, err := crypto.GenerateRandomToken("mfa_", 24)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.cleanupExpiredLocked()
		evictOldestMFA(s.mfaChallenges)
		s.mfaChallenges[crypto.HashToken(mfaTok)] = mfaPending{
			UserID:    u.ID,
			Attempts:  0,
			ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
		}
		s.mu.Unlock()
		return &LoginOutcome{
			MFARequired: true,
			MFAToken:    mfaTok,
			User:        *u,
		}, nil
	}

	return s.IssueSessionOutcome(ctx, u, false, r)
}

// VerifyMFACode completes a pending TOTP or one-time recovery code challenge.
func (s *Service) VerifyMFACode(ctx context.Context, mfaToken, code string, r *http.Request) (*LoginOutcome, error) {
	hashKey := crypto.HashToken(strings.TrimSpace(mfaToken))
	now := time.Now().UTC()

	// Atomically reserve an attempt slot before performing verification to prevent concurrent bursts.
	s.mu.Lock()
	s.cleanupExpiredLocked()
	pend, ok := s.mfaChallenges[hashKey]
	if ok {
		if now.After(pend.ExpiresAt) || pend.Attempts >= maxMFAChallengeTries {
			delete(s.mfaChallenges, hashKey)
			ok = false
		} else {
			pend.Attempts++
			s.mfaChallenges[hashKey] = pend
		}
	}
	s.mu.Unlock()
	if !ok {
		return nil, ErrUnauthorized
	}

	u, err := s.store.GetUserByID(ctx, pend.UserID)
	if err != nil || u == nil || u.Disabled {
		return nil, ErrUnauthorized
	}

	rec, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil || rec == nil || !rec.Enabled {
		return nil, ErrUnauthorized
	}

	secretBytes, err := crypto.DecryptBytes(s.cfg.MasterKey[:], rec.EncryptedSecret)
	if err != nil {
		return nil, err
	}

	trimmed := strings.TrimSpace(code)
	valid := s.validateAndConsumeTOTP(u.ID, string(secretBytes), trimmed)
	usedRecovery := false
	matchedIdx := -1
	if !valid {
		norm := crypto.HashToken(crypto.NormalizeRecoveryCode(trimmed))
		for idx, h := range rec.RecoveryCodeHashes {
			if subtle.ConstantTimeCompare([]byte(h), []byte(norm)) == 1 {
				matchedIdx = idx
				usedRecovery = true
				break
			}
		}
		if !usedRecovery {
			s.mu.Lock()
			if cur, still := s.mfaChallenges[hashKey]; still && cur.Attempts >= maxMFAChallengeTries {
				delete(s.mfaChallenges, hashKey)
			}
			s.mu.Unlock()
			return nil, ErrInvalidMFACode
		}
	}

	// Atomically consume the MFA challenge so concurrent requests cannot succeed twice.
	s.mu.Lock()
	_, stillPending := s.mfaChallenges[hashKey]
	delete(s.mfaChallenges, hashKey)
	s.mu.Unlock()
	if !stillPending {
		return nil, ErrUnauthorized
	}

	if usedRecovery {
		updated := make([]string, 0, len(rec.RecoveryCodeHashes)-1)
		updated = append(updated, rec.RecoveryCodeHashes[:matchedIdx]...)
		updated = append(updated, rec.RecoveryCodeHashes[matchedIdx+1:]...)
		rec.RecoveryCodeHashes = updated
		if err := s.store.UpsertTOTP(ctx, *rec); err != nil {
			return nil, err
		}
	}

	return s.IssueSessionOutcome(ctx, u, true, r)
}

// VerifyUserTOTPOrPassword validates either current password or TOTP code for sensitive account operations.
func (s *Service) VerifyUserTOTPOrPassword(ctx context.Context, u *store.User, password, totpCode string) (bool, error) {
	if strings.TrimSpace(password) != "" {
		ok, err := crypto.VerifyPassword(password, u.PasswordHash)
		if err == nil && ok {
			return true, nil
		}
	}
	if strings.TrimSpace(totpCode) != "" {
		rec, err := s.store.GetTOTP(ctx, u.ID)
		if err == nil && rec != nil && rec.Enabled {
			raw, err := crypto.DecryptBytes(s.cfg.MasterKey[:], rec.EncryptedSecret)
			if err == nil && s.validateAndConsumeTOTP(u.ID, string(raw), totpCode) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s *Service) IssueSessionOutcome(ctx context.Context, u *store.User, mfaVerified bool, r *http.Request) (*LoginOutcome, error) {
	plainTok, tokHash, _, err := crypto.GenerateRandomToken("cit_sid_", 32)
	if err != nil {
		return nil, err
	}
	csrfTok, _, _, err := crypto.GenerateRandomToken("csrf_", 24)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	ua := ""
	if r != nil {
		ua = limitString(r.UserAgent(), 256)
	}
	sess := store.Session{
		ID:          uuid.New(),
		UserID:      u.ID,
		TokenHash:   tokHash,
		CSRFSecret:  csrfTok,
		IPHash:      s.ClientIPHash(r),
		UserAgent:   ua,
		MFAVerified: mfaVerified,
		ExpiresAt:   now.Add(14 * 24 * time.Hour),
		LastSeenAt:  now,
		CreatedAt:   now,
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	return &LoginOutcome{
		User:        *u,
		Session:     sess,
		CookieToken: plainTok,
	}, nil
}

func (s *Service) SetSessionCookie(w http.ResponseWriter, r *http.Request, plainToken string, expiresAt time.Time) {
	isSecure := s.cfg.IsSecureCookie() || (r != nil && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")))
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    plainToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
	})
}

func (s *Service) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	isSecure := s.cfg.IsSecureCookie() || (r != nil && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")))
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}

// AuthenticateSession inspects the citadel_sid cookie and resolves active session + user.
func (s *Service) AuthenticateSession(ctx context.Context, r *http.Request) (*Principal, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, ErrUnauthorized
	}
	sess, err := s.store.GetSessionByTokenHash(ctx, crypto.HashToken(strings.TrimSpace(c.Value)))
	if err != nil || sess == nil {
		return nil, ErrUnauthorized
	}
	now := time.Now().UTC()
	if now.After(sess.ExpiresAt) {
		_ = s.store.DeleteSession(ctx, sess.ID)
		return nil, ErrUnauthorized
	}
	u, err := s.store.GetUserByID(ctx, sess.UserID)
	if err != nil || u == nil || u.Disabled {
		return nil, ErrUnauthorized
	}
	if now.Sub(sess.LastSeenAt) > 5*time.Minute {
		_ = s.store.TouchSession(ctx, sess.ID, now)
	}
	return &Principal{
		User:     u,
		AuthKind: "session",
		Session:  sess,
	}, nil
}

// VerifyCSRF checks Origin (if present) against PublicURL/request host and constant-time X-CSRF-Token.
func (s *Service) VerifyCSRF(r *http.Request, p *Principal) bool {
	if p == nil || p.AuthKind != "session" || p.Session == nil {
		return true
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !s.isAllowedSelfOrigin(origin, r) {
			return false
		}
	}
	got := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(p.Session.CSRFSecret)) == 1
}

func (s *Service) isAllowedSelfOrigin(origin string, r *http.Request) bool {
	ou, err := url.Parse(origin)
	if err != nil || ou.Scheme == "" || ou.Host == "" {
		return false
	}
	orig := strings.ToLower(ou.Scheme + "://" + ou.Host)
	if pu, err := url.Parse(s.cfg.PublicURL); err == nil && pu.Scheme != "" && pu.Host != "" {
		if orig == strings.ToLower(pu.Scheme+"://"+pu.Host) {
			return true
		}
	}
	if r != nil && r.Host != "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		if orig == strings.ToLower(scheme+"://"+r.Host) {
			return true
		}
	}
	return false
}

func (s *Service) brandName() string {
	return s.cfg.EffectiveBrandName()
}

// SetupTOTP generates a new encrypted TOTP secret, PNG QR DataURL, and 10 one-time recovery codes.
// Refuses to overwrite an already-enabled TOTP configuration without explicit disable first.
func (s *Service) SetupTOTP(ctx context.Context, u *store.User) (secret, otpauthURL, qrDataURL string, recoveryCodes []string, err error) {
	if existing, lookupErr := s.store.GetTOTP(ctx, u.ID); lookupErr == nil && existing != nil && existing.Enabled {
		return "", "", "", nil, ErrTOTPAlreadyEnabled
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.brandName(),
		AccountName: u.Email,
	})
	if err != nil {
		return "", "", "", nil, err
	}
	qrDataURL, err = encodeTOTPQRDataURL(key)
	if err != nil {
		return "", "", "", nil, err
	}
	enc, err := crypto.EncryptBytes(s.cfg.MasterKey[:], []byte(key.Secret()))
	if err != nil {
		return "", "", "", nil, err
	}
	codes, hashes, err := crypto.GenerateRecoveryCodes(10)
	if err != nil {
		return "", "", "", nil, err
	}
	if err := s.store.UpsertTOTP(ctx, store.TOTPRecord{
		UserID:             u.ID,
		EncryptedSecret:    enc,
		RecoveryCodeHashes: hashes,
		Enabled:            false,
	}); err != nil {
		return "", "", "", nil, err
	}
	return key.Secret(), key.URL(), qrDataURL, codes, nil
}

func encodeTOTPQRDataURL(key *otp.Key) (string, error) {
	img, err := key.Image(240, 240)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// EnableTOTP activates a pending TOTP configuration after validating a live 6-digit code.
func (s *Service) EnableTOTP(ctx context.Context, userID uuid.UUID, code string) error {
	rec, err := s.store.GetTOTP(ctx, userID)
	if err != nil || rec == nil {
		return fmt.Errorf("totp setup not initialized")
	}
	raw, err := crypto.DecryptBytes(s.cfg.MasterKey[:], rec.EncryptedSecret)
	if err != nil {
		return err
	}
	if !s.validateAndConsumeTOTP(userID, string(raw), code) {
		return ErrInvalidMFACode
	}
	now := time.Now().UTC()
	rec.Enabled = true
	rec.VerifiedAt = &now
	return s.store.UpsertTOTP(ctx, *rec)
}

func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	rec, err := s.store.GetTOTP(ctx, userID)
	if err != nil || rec == nil || !rec.Enabled {
		return nil, fmt.Errorf("totp is not enabled")
	}
	codes, hashes, err := crypto.GenerateRecoveryCodes(10)
	if err != nil {
		return nil, err
	}
	rec.RecoveryCodeHashes = hashes
	if err := s.store.UpsertTOTP(ctx, *rec); err != nil {
		return nil, err
	}
	return codes, nil
}

func (s *Service) DisableTOTP(ctx context.Context, userID uuid.UUID) error {
	return s.store.DeleteTOTP(ctx, userID)
}

// WebAuthn Support

type webauthnUser struct {
	user  store.User
	creds []webauthn.Credential
}

func (w *webauthnUser) WebAuthnID() []byte                         { return w.user.ID[:] }
func (w *webauthnUser) WebAuthnName() string                       { return w.user.Email }
func (w *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }
func (w *webauthnUser) WebAuthnDisplayName() string {
	if strings.TrimSpace(w.user.Name) != "" {
		return w.user.Name
	}
	return w.user.Email
}

func (s *Service) loadWebAuthnUser(ctx context.Context, u *store.User) (*webauthnUser, error) {
	records, err := s.store.ListPasskeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(records))
	for _, r := range records {
		var c webauthn.Credential
		if err := json.Unmarshal(r.CredentialJSON, &c); err == nil && len(c.ID) > 0 {
			creds = append(creds, c)
		}
	}
	return &webauthnUser{user: *u, creds: creds}, nil
}

func (s *Service) newWebAuthn(r *http.Request) (*webauthn.WebAuthn, error) {
	rpID := s.cfg.WebAuthnRPID
	origins := append([]string(nil), s.cfg.WebAuthnOrigins...)

	// Only dynamically accept localhost/dev origins in DevMode or local loopback development.
	// Production strictly enforces configured WebAuthnOrigins (HTTPS PublicURL).
	if r != nil && (s.cfg.DevMode || rpID == "localhost" || rpID == "127.0.0.1") {
		if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
			if ou, err := url.Parse(orig); err == nil && ou.Hostname() != "" {
				scheme := strings.ToLower(ou.Scheme)
				host := strings.ToLower(ou.Hostname())
				if (scheme == "http" || scheme == "https") && (host == "localhost" || host == "127.0.0.1" || host == strings.ToLower(rpID)) {
					origins = appendUnique(origins, scheme+"://"+ou.Host)
				}
			}
		}
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: s.brandName(),
		RPID:          rpID,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func (s *Service) BeginPasskeyRegistration(ctx context.Context, u *store.User, label string, r *http.Request) (string, *protocol.CredentialCreation, error) {
	wa, err := s.newWebAuthn(r)
	if err != nil {
		return "", nil, err
	}
	wu, err := s.loadWebAuthnUser(ctx, u)
	if err != nil {
		return "", nil, err
	}
	exclusions := make([]protocol.CredentialDescriptor, 0, len(wu.creds))
	for _, c := range wu.creds {
		exclusions = append(exclusions, c.Descriptor())
	}
	creation, sess, err := wa.BeginRegistration(wu, webauthn.WithExclusions(exclusions))
	if err != nil {
		return "", nil, err
	}
	cid, _, _, err := crypto.GenerateRandomToken("pkreg_", 18)
	if err != nil {
		return "", nil, err
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Passkey"
	}
	s.mu.Lock()
	s.cleanupExpiredLocked()
	evictOldestCeremony(s.regSessions)
	s.regSessions[cid] = passkeyCeremony{
		UserID:    u.ID,
		Label:     limitString(label, 64),
		Session:   *sess,
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
	}
	s.mu.Unlock()
	return cid, creation, nil
}

func (s *Service) FinishPasskeyRegistration(ctx context.Context, u *store.User, ceremonyID string, parsed *protocol.ParsedCredentialCreationData, r *http.Request) (*store.PasskeyRecord, error) {
	s.mu.Lock()
	s.cleanupExpiredLocked()
	cer, ok := s.regSessions[ceremonyID]
	delete(s.regSessions, ceremonyID)
	s.mu.Unlock()
	if !ok || cer.UserID != u.ID || time.Now().UTC().After(cer.ExpiresAt) {
		return nil, fmt.Errorf("passkey registration ceremony expired")
	}

	wa, err := s.newWebAuthn(r)
	if err != nil {
		return nil, err
	}
	wu, err := s.loadWebAuthnUser(ctx, u)
	if err != nil {
		return nil, err
	}
	cred, err := wa.CreateCredential(wu, cer.Session, parsed)
	if err != nil {
		return nil, err
	}
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, err
	}
	rec := store.PasskeyRecord{
		ID:             uuid.New(),
		UserID:         u.ID,
		Label:          cer.Label,
		CredentialID:   cred.ID,
		CredentialJSON: credJSON,
		SignCount:      cred.Authenticator.SignCount,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.store.CreatePasskey(ctx, rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Service) BeginPasskeyLogin(ctx context.Context, email string, r *http.Request) (string, *protocol.CredentialAssertion, error) {
	wa, err := s.newWebAuthn(r)
	if err != nil {
		return "", nil, err
	}
	var (
		assertion *protocol.CredentialAssertion
		sess      *webauthn.SessionData
		userID    uuid.UUID
	)
	if strings.TrimSpace(email) != "" {
		u, uErr := s.store.GetUserByEmail(ctx, email)
		if uErr == nil && u != nil && !u.Disabled {
			if wu, lErr := s.loadWebAuthnUser(ctx, u); lErr == nil && len(wu.creds) > 0 {
				assertion, sess, err = wa.BeginLogin(wu)
				userID = u.ID
			}
		}
	}
	if assertion == nil && err == nil {
		assertion, sess, err = wa.BeginDiscoverableLogin()
	}
	if err != nil {
		return "", nil, err
	}

	cid, _, _, err := crypto.GenerateRandomToken("pklog_", 18)
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	s.cleanupExpiredLocked()
	evictOldestCeremony(s.loginSessions)
	s.loginSessions[cid] = passkeyCeremony{
		UserID:    userID,
		Session:   *sess,
		ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
	}
	s.mu.Unlock()
	return cid, assertion, nil
}

func (s *Service) FinishPasskeyLogin(ctx context.Context, ceremonyID string, parsed *protocol.ParsedCredentialAssertionData, r *http.Request) (*LoginOutcome, error) {
	s.mu.Lock()
	s.cleanupExpiredLocked()
	cer, ok := s.loginSessions[ceremonyID]
	delete(s.loginSessions, ceremonyID)
	s.mu.Unlock()
	if !ok || time.Now().UTC().After(cer.ExpiresAt) {
		return nil, fmt.Errorf("passkey login ceremony expired")
	}

	wa, err := s.newWebAuthn(r)
	if err != nil {
		return nil, err
	}

	var matchedUser *store.User
	var cred *webauthn.Credential

	if cer.UserID != uuid.Nil {
		u, err := s.store.GetUserByID(ctx, cer.UserID)
		if err != nil || u == nil || u.Disabled {
			return nil, ErrUnauthorized
		}
		wu, err := s.loadWebAuthnUser(ctx, u)
		if err != nil {
			return nil, err
		}
		cred, err = wa.ValidateLogin(wu, cer.Session, parsed)
		if err != nil {
			return nil, ErrUnauthorized
		}
		matchedUser = u
	} else {
		cred, err = wa.ValidateDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
			uid, lookupErr := s.store.GetUserIDByCredentialID(ctx, rawID)
			if lookupErr != nil || uid == nil {
				if parsedUUID, parseErr := uuid.FromBytes(userHandle); parseErr == nil {
					uid = &parsedUUID
				}
			}
			if uid == nil {
				return nil, ErrUnauthorized
			}
			u, uErr := s.store.GetUserByID(ctx, *uid)
			if uErr != nil || u == nil || u.Disabled {
				return nil, ErrUnauthorized
			}
			matchedUser = u
			return s.loadWebAuthnUser(ctx, u)
		}, cer.Session, parsed)
		if err != nil || matchedUser == nil {
			return nil, ErrUnauthorized
		}
	}

	if cred != nil {
		_ = s.store.UpdatePasskeySignCount(ctx, cred.ID, cred.Authenticator.SignCount, time.Now().UTC())
	}
	return s.IssueSessionOutcome(ctx, matchedUser, true, r)
}

// EvaluateAppAccess resolves effective login/admin authorization and permission list
// according to PROTOCOL.md sections 4.2 & 4.4.
func EvaluateAppAccess(u *store.User, app *store.App, grant *store.UserAppGrant) AppAccess {
	if u == nil || app == nil || u.Disabled {
		return AppAccess{}
	}

	rolePerms := make(map[string][]string, len(app.DefinedRoles))
	for _, r := range app.DefinedRoles {
		rolePerms[r.Role] = r.Permissions
	}

	if u.GlobalRole == store.GlobalRoleSuperAdmin {
		perms := []string{"admin:*"}
		if adminRolePerms, ok := rolePerms["admin"]; ok {
			perms = append(perms, adminRolePerms...)
		} else {
			for _, r := range app.DefinedRoles {
				perms = append(perms, r.Permissions...)
			}
		}
		return AppAccess{
			AllowLogin:  app.LoginPolicy != store.LoginPolicyDisabled,
			AllowAdmin:  true,
			AppRole:     "admin",
			Permissions: dedupeStrings(perms),
		}
	}

	allowLogin := false
	switch app.LoginPolicy {
	case store.LoginPolicyDisabled:
		allowLogin = false
	case store.LoginPolicyGrantRequired:
		allowLogin = grant != nil && grant.AllowLogin
	case store.LoginPolicyOpen:
		allowLogin = grant == nil || grant.AllowLogin
	default:
		allowLogin = false
	}

	allowAdmin := grant != nil && grant.AllowAdmin
	appRole := "viewer"
	if grant != nil && strings.TrimSpace(grant.AppRole) != "" {
		appRole = grant.AppRole
	}

	var perms []string
	if defined, ok := rolePerms[appRole]; ok {
		perms = append(perms, defined...)
	}
	if grant != nil && len(grant.CustomPermissions) > 0 {
		perms = append(perms, grant.CustomPermissions...)
	}
	return AppAccess{
		AllowLogin:  allowLogin,
		AllowAdmin:  allowAdmin,
		AppRole:     appRole,
		Permissions: dedupeStrings(perms),
	}
}

// SanitizeReturnURL guards against Open Redirect vulnerabilities while allowing
// relative Citadel paths and (optionally) registered app public origins.
func (s *Service) SanitizeReturnURL(ctx context.Context, raw string, allowAppOrigins bool) string {
	rd := strings.TrimSpace(raw)
	if rd == "" {
		return "/"
	}
	for i := 0; i < len(rd); i++ {
		if rd[i] < 0x20 || rd[i] == 0x7f {
			return "/"
		}
	}
	if strings.ContainsRune(rd, '\\') {
		return "/"
	}
	if strings.HasPrefix(rd, "/") {
		if strings.HasPrefix(rd, "//") {
			return "/"
		}
		return rd
	}

	u, err := url.Parse(rd)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "/"
	}
	targetOrigin := strings.ToLower(u.Scheme + "://" + u.Host)
	if pu, err := url.Parse(s.cfg.PublicURL); err == nil && pu.Scheme != "" && pu.Host != "" {
		if targetOrigin == strings.ToLower(pu.Scheme+"://"+pu.Host) {
			uri := u.RequestURI()
			if !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") {
				return "/"
			}
			return uri
		}
	}
	if allowAppOrigins {
		apps, err := s.store.ListApps(ctx)
		if err == nil {
			for _, a := range apps {
				if a.PublicURL == "" {
					continue
				}
				if au, err := url.Parse(a.PublicURL); err == nil && au.Scheme != "" && au.Host != "" {
					if targetOrigin == strings.ToLower(au.Scheme+"://"+au.Host) {
						return rd
					}
				}
			}
		}
	}
	return "/"
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func appendUnique(list []string, item string) []string {
	for _, v := range list {
		if strings.EqualFold(v, item) {
			return list
		}
	}
	return append(list, item)
}

func limitString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

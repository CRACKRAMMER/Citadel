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
	"path"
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

const (
	SessionCookieName       = "citadel_sid"
	SecureSessionCookieName = "__Host-citadel_sid"
)

var (
	ErrUnauthorized             = errors.New("authentication required")
	ErrForbidden                = errors.New("insufficient permissions")
	ErrInvalidMFACode           = errors.New("invalid verification or recovery code")
	ErrTOTPAlreadyEnabled       = errors.New("totp is already enabled")
	ErrRateLimited              = errors.New("rate limit exceeded")
	ErrCeremonyExpired          = errors.New("passkey ceremony expired")
	ErrPasskeyUnknownCredential = errors.New("passkey credential unknown")
	ErrPasskeyCloneDetected     = errors.New("passkey authenticator clone detected")
)

const (
	maxInMemoryChallenges = 4096
	maxMFAChallengeTries  = 5
	maxPerRateBucket      = 4096
	maxRateLimitBuckets   = 32768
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
	CreatedAt time.Time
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
	buckets map[string]map[string]rateEntry
	total   int
	ops     uint64
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{buckets: make(map[string]map[string]rateEntry)}
}

func (rl *RateLimiter) Allow(bucket, subject string, limit int, window time.Duration) bool {
	now := time.Now().UTC()
	subjectKey := crypto.HashToken(subject)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.ops++
	if rl.ops%256 == 0 || rl.total > 4096 {
		for bName, bMap := range rl.buckets {
			for k, v := range bMap {
				if now.After(v.reset) {
					delete(bMap, k)
					rl.total--
				}
			}
			if len(bMap) == 0 {
				delete(rl.buckets, bName)
			}
		}
	}

	bMap, exists := rl.buckets[bucket]
	if !exists {
		bMap = make(map[string]rateEntry)
		rl.buckets[bucket] = bMap
	}

	e, ok := bMap[subjectKey]
	if !ok || now.After(e.reset) {
		if !ok {
			if len(bMap) >= maxPerRateBucket {
				var oldestKey string
				var oldestTime time.Time
				for k, v := range bMap {
					if oldestKey == "" || v.reset.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.reset
					}
				}
				if oldestKey != "" {
					delete(bMap, oldestKey)
					rl.total--
				}
			} else if rl.total >= maxRateLimitBuckets {
				// Evict oldest within the largest bucket so one bucket cannot starve another.
				var largestMap map[string]rateEntry
				for _, m := range rl.buckets {
					if len(m) > len(largestMap) {
						largestMap = m
					}
				}
				if largestMap != nil {
					var oldestKey string
					var oldestTime time.Time
					for k, v := range largestMap {
						if oldestKey == "" || v.reset.Before(oldestTime) {
							oldestKey = k
							oldestTime = v.reset
						}
					}
					if oldestKey != "" {
						delete(largestMap, oldestKey)
						rl.total--
					}
				}
			}
			rl.total++
		}
		bMap[subjectKey] = rateEntry{count: 1, reset: now.Add(window)}
		return true
	}
	if e.count >= limit {
		return false
	}
	e.count++
	bMap[subjectKey] = e
	return true
}

type Service struct {
	cfg   *config.Config
	store store.Store

	mu            sync.Mutex
	mfaChallenges map[string]mfaPending
	regSessions   map[string]passkeyCeremony
	loginSessions map[string]passkeyCeremony
	rateLimiter   *RateLimiter
}

func NewService(cfg *config.Config, st store.Store) *Service {
	return &Service{
		cfg:           cfg,
		store:         st,
		mfaChallenges: make(map[string]mfaPending),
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

func (s *Service) isTrustedProxyPeer(r *http.Request) bool {
	if r == nil {
		return false
	}
	peerHost := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(peerHost); err == nil && host != "" {
		peerHost = host
	}
	peerIP := net.ParseIP(peerHost)
	if peerIP == nil {
		return false
	}
	if s.cfg != nil {
		return s.cfg.IsTrustedProxy(peerIP)
	}
	return peerIP.IsLoopback()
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

	if s.isTrustedProxyPeer(r) {
		if s.cfg != nil && s.cfg.TrustedIPHeader != "" {
			if ip := parseSingleIP(r.Header.Get(s.cfg.TrustedIPHeader)); ip != "" {
				return ip
			}
			// Do not fall back to spoofable headers when TrustedIPHeader is explicitly configured.
			if peerIP != nil {
				return peerIP.String()
			}
			return peerHost
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ipStr := parseSingleIP(parts[i])
				if ipStr == "" {
					continue
				}
				ip := net.ParseIP(ipStr)
				if s.cfg != nil && s.cfg.IsTrustedProxy(ip) {
					continue
				}
				return ipStr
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
	return s.rateLimiter.Allow(bucket, subject, limit, window)
}

func (s *Service) cleanupExpiredLocked() {
	now := time.Now().UTC()
	for k, v := range s.mfaChallenges {
		if now.After(v.ExpiresAt) {
			delete(s.mfaChallenges, k)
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

// InvalidatePendingMFAByUser removes all pending MFA challenges and passkey ceremonies for a user.
func (s *Service) InvalidatePendingMFAByUser(userID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.mfaChallenges {
		if v.UserID == userID {
			delete(s.mfaChallenges, k)
		}
	}
	for k, v := range s.regSessions {
		if v.UserID == userID {
			delete(s.regSessions, k)
		}
	}
	for k, v := range s.loginSessions {
		if v.UserID == userID {
			delete(s.loginSessions, k)
		}
	}
}

func totpAAD(userID uuid.UUID) []byte {
	return []byte("citadel-totp-v1:" + userID.String())
}

func (s *Service) decryptTOTPSecret(userID uuid.UUID, enc []byte) (string, error) {
	raw, err := crypto.DecryptBytesWithAAD(s.cfg.MasterKey[:], enc, totpAAD(userID))
	if err == nil {
		return string(raw), nil
	}
	// Legacy compatibility for rows encrypted prior to AAD binding.
	raw, legacyErr := crypto.DecryptBytes(s.cfg.MasterKey[:], enc)
	if legacyErr != nil {
		return "", err
	}
	return string(raw), nil
}

func matchingTOTPStep(secret, code string, now time.Time) (int64, bool) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != 6 {
		return 0, false
	}
	for i := 0; i < 6; i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return 0, false
		}
	}
	baseStep := now.UTC().Unix() / 30
	opts := totp.ValidateOpts{
		Period:    30,
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	}
	for _, delta := range []int64{-1, 0, 1} {
		step := baseStep + delta
		if step <= 0 {
			continue
		}
		ok, err := totp.ValidateCustom(trimmed, secret, time.Unix(step*30, 0).UTC(), opts)
		if err == nil && ok {
			return step, true
		}
	}
	return 0, false
}

// validateAndConsumeTOTP validates a 6-digit TOTP code and enforces monotonic DB-backed replay protection.
func (s *Service) validateAndConsumeTOTP(ctx context.Context, userID uuid.UUID, secret, code string) (bool, error) {
	step, ok := matchingTOTPStep(secret, code, time.Now().UTC())
	if !ok {
		return false, nil
	}
	return s.store.AdvanceTOTPStep(ctx, userID, step)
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

func (s *Service) issueMFAChallenge(u *store.User) (*LoginOutcome, error) {
	mfaTok, _, _, err := crypto.GenerateRandomToken("mfa_", 24)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.mu.Lock()
	s.cleanupExpiredLocked()
	evictOldestMFA(s.mfaChallenges)
	s.mfaChallenges[crypto.HashToken(mfaTok)] = mfaPending{
		UserID:    u.ID,
		Attempts:  0,
		CreatedAt: now,
		ExpiresAt: now.Add(5 * time.Minute),
	}
	s.mu.Unlock()
	return &LoginOutcome{
		MFARequired: true,
		MFAToken:    mfaTok,
		User:        *u,
	}, nil
}

// LoginWithPassword verifies credentials and returns either an MFA challenge or a completed session.
func (s *Service) LoginWithPassword(ctx context.Context, email, password string, r *http.Request) (*LoginOutcome, error) {
	if len(password) == 0 || len(password) > 128 {
		return nil, ErrUnauthorized
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" || len(normEmail) > 254 {
		crypto.DummyVerifyPasswordCtx(vctx, password)
		return nil, ErrUnauthorized
	}

	u, err := s.store.GetUserByEmail(ctx, normEmail)
	if err != nil {
		return nil, err
	}
	if u == nil || u.Disabled {
		crypto.DummyVerifyPasswordCtx(vctx, password)
		return nil, ErrUnauthorized
	}
	ok, err := crypto.VerifyPasswordCtx(vctx, password, u.PasswordHash)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return nil, err
		}
		return nil, ErrUnauthorized
	}
	if !ok {
		return nil, ErrUnauthorized
	}

	totpRec, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil {
		// Fail closed: never bypass MFA if TOTP state lookup fails.
		return nil, err
	}
	if totpRec != nil && totpRec.Enabled {
		return s.issueMFAChallenge(u)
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

	if !s.AllowRate("mfa_user", pend.UserID.String(), 10, 15*time.Minute) {
		return nil, ErrRateLimited
	}

	u, err := s.store.GetUserByID(ctx, pend.UserID)
	if err != nil || u == nil || u.Disabled || u.UpdatedAt.After(pend.CreatedAt) {
		s.mu.Lock()
		delete(s.mfaChallenges, hashKey)
		s.mu.Unlock()
		return nil, ErrUnauthorized
	}

	rec, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil || rec == nil || !rec.Enabled {
		s.mu.Lock()
		delete(s.mfaChallenges, hashKey)
		s.mu.Unlock()
		return nil, ErrUnauthorized
	}

	secret, err := s.decryptTOTPSecret(u.ID, rec.EncryptedSecret)
	if err != nil {
		return nil, err
	}

	trimmed := strings.TrimSpace(code)
	step, isTOTP := matchingTOTPStep(secret, trimmed, now)
	recoveryNormHash := ""
	if !isTOTP {
		norm := crypto.HashToken(crypto.NormalizeRecoveryCode(trimmed))
		for _, h := range rec.RecoveryCodeHashes {
			if subtle.ConstantTimeCompare([]byte(h), []byte(norm)) == 1 {
				recoveryNormHash = norm
				break
			}
		}
		if recoveryNormHash == "" {
			s.mu.Lock()
			if cur, still := s.mfaChallenges[hashKey]; still && cur.Attempts >= maxMFAChallengeTries {
				delete(s.mfaChallenges, hashKey)
			}
			s.mu.Unlock()
			return nil, ErrInvalidMFACode
		}
	}

	// Atomically consume the MFA challenge before advancing step / consuming recovery code.
	s.mu.Lock()
	_, stillPending := s.mfaChallenges[hashKey]
	delete(s.mfaChallenges, hashKey)
	s.mu.Unlock()
	if !stillPending {
		return nil, ErrUnauthorized
	}

	if isTOTP {
		advanced, err := s.store.AdvanceTOTPStep(ctx, u.ID, step)
		if err != nil {
			return nil, err
		}
		if !advanced {
			return nil, ErrInvalidMFACode
		}
	} else {
		consumed, err := s.store.ConsumeRecoveryCode(ctx, u.ID, recoveryNormHash)
		if err != nil {
			return nil, err
		}
		if !consumed {
			return nil, ErrInvalidMFACode
		}
	}

	return s.IssueSessionOutcome(ctx, u, true, r)
}

// VerifyCurrentPassword verifies the user's current password for sensitive step-up operations.
func (s *Service) VerifyCurrentPassword(ctx context.Context, u *store.User, password string) (bool, error) {
	if u == nil || len(password) == 0 || len(password) > 128 {
		return false, nil
	}
	vctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return crypto.VerifyPasswordCtx(vctx, password, u.PasswordHash)
}

// VerifyTOTPDisableStepUp requires BOTH a valid current password AND a valid TOTP or recovery code.
func (s *Service) VerifyTOTPDisableStepUp(ctx context.Context, u *store.User, password, code string) (bool, error) {
	if u == nil || strings.TrimSpace(code) == "" {
		return false, nil
	}
	pwdOK, err := s.VerifyCurrentPassword(ctx, u, password)
	if err != nil {
		return false, err
	}
	if !pwdOK {
		return false, nil
	}
	rec, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil {
		return false, err
	}
	if rec == nil || !rec.Enabled {
		return false, nil
	}
	secret, err := s.decryptTOTPSecret(u.ID, rec.EncryptedSecret)
	if err != nil {
		return false, err
	}
	trimmed := strings.TrimSpace(code)
	if ok, err := s.validateAndConsumeTOTP(ctx, u.ID, secret, trimmed); err != nil {
		return false, err
	} else if ok {
		return true, nil
	}
	norm := crypto.HashToken(crypto.NormalizeRecoveryCode(trimmed))
	return s.store.ConsumeRecoveryCode(ctx, u.ID, norm)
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

func (s *Service) isSecureCookieRequest(r *http.Request) bool {
	if s.cfg != nil && s.cfg.IsSecureCookie() {
		return true
	}
	if r != nil && r.TLS != nil {
		return true
	}
	if r != nil && s.isTrustedProxyPeer(r) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return false
}

func (s *Service) SessionCookieNameForRequest(r *http.Request) string {
	if s.isSecureCookieRequest(r) {
		return SecureSessionCookieName
	}
	return SessionCookieName
}

func (s *Service) SetSessionCookie(w http.ResponseWriter, r *http.Request, plainToken string, expiresAt time.Time) {
	isSecure := s.isSecureCookieRequest(r)
	name := SessionCookieName
	if isSecure {
		name = SecureSessionCookieName
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    plainToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   int(time.Until(expiresAt).Seconds()),
	})
	if isSecure {
		// Clear legacy non-prefixed session cookie when operating under HTTPS.
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
			Expires:  time.Unix(0, 0).UTC(),
		})
	}
}

func (s *Service) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	isSecure := s.isSecureCookieRequest(r)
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
	if isSecure {
		http.SetCookie(w, &http.Cookie{
			Name:     SecureSessionCookieName,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
			Expires:  time.Unix(0, 0).UTC(),
		})
	}
}

// AuthenticateSession inspects the active session cookie and resolves active session + user.
func (s *Service) AuthenticateSession(ctx context.Context, r *http.Request) (*Principal, error) {
	expectedName := s.SessionCookieNameForRequest(r)
	var tokenVal string
	matchCount := 0
	for _, c := range r.Cookies() {
		if c.Name == expectedName {
			matchCount++
			tokenVal = strings.TrimSpace(c.Value)
		}
	}
	// Reject missing or duplicate session cookies to prevent cookie-tossing ambiguity.
	if matchCount != 1 || tokenVal == "" {
		return nil, ErrUnauthorized
	}
	sess, err := s.store.GetSessionByTokenHash(ctx, crypto.HashToken(tokenVal))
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
		if !s.IsAllowedSelfOrigin(origin, r) {
			return false
		}
	}
	got := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(p.Session.CSRFSecret)) == 1
}

// IsAllowedSelfOrigin checks whether an Origin header matches Citadel's configured PublicURL
// (or request host in DevMode / test environments).
func (s *Service) IsAllowedSelfOrigin(origin string, r *http.Request) bool {
	ou, err := url.Parse(origin)
	if err != nil || ou.Scheme == "" || ou.Host == "" {
		return false
	}
	orig := strings.ToLower(ou.Scheme + "://" + ou.Host)
	if s.cfg != nil {
		if pu, err := url.Parse(s.cfg.PublicURL); err == nil && pu.Scheme != "" && pu.Host != "" {
			if orig == strings.ToLower(pu.Scheme+"://"+pu.Host) {
				return true
			}
		}
	}
	if r != nil && r.Host != "" && (s.cfg == nil || s.cfg.DevMode || strings.TrimSpace(s.cfg.PublicURL) == "") {
		scheme := "http"
		if r.TLS != nil || (s.isTrustedProxyPeer(r) && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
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
	existing, lookupErr := s.store.GetTOTP(ctx, u.ID)
	if lookupErr != nil {
		return "", "", "", nil, lookupErr
	}
	if existing != nil && existing.Enabled {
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
	enc, err := crypto.EncryptBytesWithAAD(s.cfg.MasterKey[:], []byte(key.Secret()), totpAAD(u.ID))
	if err != nil {
		return "", "", "", nil, err
	}
	codes, hashes, err := crypto.GenerateRecoveryCodes(10)
	if err != nil {
		return "", "", "", nil, err
	}
	if err := s.store.UpsertPendingTOTP(ctx, store.TOTPRecord{
		UserID:             u.ID,
		EncryptedSecret:    enc,
		RecoveryCodeHashes: hashes,
		Enabled:            false,
	}); err != nil {
		if errors.Is(err, store.ErrTOTPAlreadyEnabled) {
			return "", "", "", nil, ErrTOTPAlreadyEnabled
		}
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
	if err != nil {
		return err
	}
	if rec == nil {
		return fmt.Errorf("totp setup not initialized")
	}
	if rec.Enabled {
		return ErrTOTPAlreadyEnabled
	}
	secret, err := s.decryptTOTPSecret(userID, rec.EncryptedSecret)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	step, ok := matchingTOTPStep(secret, code, now)
	if !ok {
		return ErrInvalidMFACode
	}
	rec.Enabled = true
	rec.VerifiedAt = &now
	rec.LastUsedStep = step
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
			if r.SignCount > c.Authenticator.SignCount {
				c.Authenticator.SignCount = r.SignCount
			}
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
		return nil, ErrCeremonyExpired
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
	if err := s.store.CreatePasskeyWithLimit(ctx, rec, 20); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Service) BeginPasskeyLogin(_ context.Context, _ string, r *http.Request) (string, *protocol.CredentialAssertion, error) {
	wa, err := s.newWebAuthn(r)
	if err != nil {
		return "", nil, err
	}
	// Always use discoverable login without allowCredentials to prevent email/passkey enumeration.
	assertion, sess, err := wa.BeginDiscoverableLogin()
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
		return nil, ErrCeremonyExpired
	}

	wa, err := s.newWebAuthn(r)
	if err != nil {
		return nil, err
	}

	var matchedUser *store.User
	var unknownCred bool

	cred, err := wa.ValidateDiscoverableLogin(func(rawID, _ []byte) (webauthn.User, error) {
		uid, lookupErr := s.store.GetUserIDByCredentialID(ctx, rawID)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if uid == nil {
			unknownCred = true
			return nil, ErrPasskeyUnknownCredential
		}
		u, uErr := s.store.GetUserByID(ctx, *uid)
		if uErr != nil {
			return nil, uErr
		}
		if u == nil || u.Disabled {
			return nil, ErrUnauthorized
		}
		matchedUser = u
		return s.loadWebAuthnUser(ctx, u)
	}, cer.Session, parsed)
	if unknownCred {
		return nil, ErrPasskeyUnknownCredential
	}
	if err != nil || matchedUser == nil || cred == nil {
		return nil, ErrUnauthorized
	}
	if cred.Authenticator.CloneWarning {
		return nil, ErrPasskeyCloneDetected
	}

	if credJSON, mErr := json.Marshal(cred); mErr == nil {
		_ = s.store.UpdatePasskeyAfterLogin(ctx, cred.ID, credJSON, cred.Authenticator.SignCount, time.Now().UTC())
	} else {
		_ = s.store.UpdatePasskeySignCount(ctx, cred.ID, cred.Authenticator.SignCount, time.Now().UTC())
	}

	// Only skip TOTP when the authenticator performed User Verification (biometric/PIN).
	if !cred.Flags.UserVerified {
		totpRec, totpErr := s.store.GetTOTP(ctx, matchedUser.ID)
		if totpErr != nil {
			return nil, totpErr
		}
		if totpRec != nil && totpRec.Enabled {
			return s.issueMFAChallenge(matchedUser)
		}
	}

	return s.IssueSessionOutcome(ctx, matchedUser, cred.Flags.UserVerified, r)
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

func sanitizeRelativeReturnURI(raw string) string {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	cleanPath := path.Clean(u.Path)
	if !strings.HasPrefix(cleanPath, "/") {
		return "/"
	}
	if cleanPath == "/oauth/logout" || strings.HasPrefix(cleanPath, "/oauth/logout/") ||
		cleanPath == "/api" || strings.HasPrefix(cleanPath, "/api/") ||
		cleanPath == "/internal" || strings.HasPrefix(cleanPath, "/internal/") {
		return "/"
	}
	// Preserve trailing slash for directory paths like /blog/ or /play/
	if strings.HasSuffix(u.Path, "/") && cleanPath != "/" {
		cleanPath += "/"
	}
	out := cleanPath
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		out += "#" + u.Fragment
	}
	return out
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
		return sanitizeRelativeReturnURI(rd)
	}

	u, err := url.Parse(rd)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "/"
	}
	targetOrigin := strings.ToLower(u.Scheme + "://" + u.Host)
	if pu, err := url.Parse(s.cfg.PublicURL); err == nil && pu.Scheme != "" && pu.Host != "" {
		if targetOrigin == strings.ToLower(pu.Scheme+"://"+pu.Host) {
			return sanitizeRelativeReturnURI(u.RequestURI())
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
						return u.String()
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

func limitString(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
)

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleSecurityPassword(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_pw_user", p.User.ID.String(), 10, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	ok, err := crypto.VerifyPassword(req.CurrentPassword, p.User.PasswordHash)
	if err != nil || !ok {
		writeError(w, http.StatusUnauthorized, "invalid_password", "当前密码不正确")
		return
	}
	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), p.User.ID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "update_failed", err.Error())
		return
	}
	if p.Session != nil {
		_ = s.store.DeleteOtherSessionsForUser(r.Context(), p.User.ID, p.Session.ID)
	}
	_ = s.store.RevokeOAuthTokensByUser(r.Context(), p.User.ID, time.Now().UTC())
	s.recordAudit(r.Context(), r, p.User, "security.password_change", "", &p.User.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSecurityTOTPSetup(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	secret, otpauthURL, qrDataURL, codes, err := s.auth.SetupTOTP(r.Context(), p.User)
	if err != nil {
		if errors.Is(err, auth.ErrTOTPAlreadyEnabled) {
			writeError(w, http.StatusConflict, "totp_already_enabled", "当前账号已启用双因素认证，如需重新绑定请先关闭现有 TOTP")
			return
		}
		writeError(w, http.StatusInternalServerError, "totp_setup_failed", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.totp_setup_init", "", &p.User.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":         secret,
		"otpauth_url":    otpauthURL,
		"qr_data_url":    qrDataURL,
		"recovery_codes": codes,
	})
}

type totpEnableRequest struct {
	Code string `json:"code"`
}

func (s *Server) handleSecurityTOTPEnable(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_totp_enable", p.User.ID.String(), 15, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
		return
	}
	var req totpEnableRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	if err := s.auth.EnableTOTP(r.Context(), p.User.ID, req.Code); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_totp", "6 位验证码校验失败，请检查设备时间或重试")
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.totp_enable", "", &p.User.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type verifyCredentialRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (s *Server) handleSecurityTOTPRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_totp_regen", p.User.ID.String(), 10, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	var req verifyCredentialRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	ok, _ := s.auth.VerifyUserTOTPOrPassword(r.Context(), p.User, req.Password, req.Code)
	if !ok {
		writeError(w, http.StatusUnauthorized, "verification_failed", "请提供正确的当前密码或 6 位 TOTP 验证码")
		return
	}
	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), p.User.ID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "totp_not_enabled", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.totp_recovery_regen", "", &p.User.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (s *Server) handleSecurityTOTPDisable(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_totp_disable", p.User.ID.String(), 10, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	var req verifyCredentialRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	ok, _ := s.auth.VerifyUserTOTPOrPassword(r.Context(), p.User, req.Password, req.Code)
	if !ok {
		writeError(w, http.StatusUnauthorized, "verification_failed", "请提供正确的当前密码或 6 位 TOTP 验证码")
		return
	}
	if err := s.auth.DisableTOTP(r.Context(), p.User.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "disable_failed", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.totp_disable", "", &p.User.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSecurityPasskeyList(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	items, err := s.store.ListPasskeys(r.Context(), p.User.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load passkeys")
		return
	}
	if items == nil {
		items = []store.PasskeyRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": items})
}

type passkeyRegBeginRequest struct {
	Label string `json:"label"`
}

const (
	maxPasskeysPerUser   = 32
	maxActivePATsPerUser = 50
)

func (s *Server) handleSecurityPasskeyRegBegin(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_pk_reg_begin", p.User.ID.String(), 15, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	if existing, err := s.store.ListPasskeys(r.Context(), p.User.ID); err == nil && len(existing) >= maxPasskeysPerUser {
		writeError(w, http.StatusBadRequest, "passkey_limit_reached", "当前账号已达 Passkey 数量上限")
		return
	}
	var req passkeyRegBeginRequest
	_ = decodeJSONPermissive(r, &req)
	cid, creation, err := s.auth.BeginPasskeyRegistration(r.Context(), p.User, req.Label, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey_reg_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ceremony_id": cid,
		"options":     creation,
	})
}

type passkeyRegFinishRequest struct {
	CeremonyID string          `json:"ceremony_id"`
	Credential json.RawMessage `json:"credential"`
}

func (s *Server) handleSecurityPasskeyRegFinish(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_pk_reg_finish", p.User.ID.String(), 15, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	if existing, err := s.store.ListPasskeys(r.Context(), p.User.ID); err == nil && len(existing) >= maxPasskeysPerUser {
		writeError(w, http.StatusBadRequest, "passkey_limit_reached", "当前账号已达 Passkey 数量上限")
		return
	}
	var req passkeyRegFinishRequest
	if err := decodeJSON(r, &req); err != nil || req.CeremonyID == "" || len(req.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_json", "ceremony_id and credential are required")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_credential", "无法解析 Passkey 注册数据")
		return
	}
	rec, err := s.auth.FinishPasskeyRegistration(r.Context(), p.User, req.CeremonyID, parsed, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey_finish_failed", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.passkey_add", "", &p.User.ID, map[string]any{
		"label": rec.Label,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"passkey": rec})
}

func (s *Server) handleSecurityPasskeyDelete(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid passkey UUID")
		return
	}
	if err := s.store.DeletePasskey(r.Context(), id, p.User.ID); err == store.ErrNotFound {
		writeError(w, http.StatusNotFound, "not_found", "passkey not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.passkey_delete", "", &p.User.ID, map[string]any{
		"passkey_id": id.String(),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSecuritySessionsList(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	sessions, err := s.store.ListSessionsByUser(r.Context(), p.User.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load sessions")
		return
	}
	type sessionRow struct {
		store.Session
		Current bool `json:"current"`
	}
	out := make([]sessionRow, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, sessionRow{
			Session: sess,
			Current: p.Session != nil && sess.ID == p.Session.ID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleSecuritySessionDelete(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid session UUID")
		return
	}
	if err := s.store.DeleteSessionByIDForUser(r.Context(), id, p.User.ID); err == store.ErrNotFound {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	if p.Session != nil && id == p.Session.ID {
		s.auth.ClearSessionCookie(w, r)
	}
	s.recordAudit(r.Context(), r, p.User, "security.session_revoke", "", &p.User.ID, map[string]any{
		"session_id": id.String(),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSecuritySessionsRevokeOthers(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if p.Session == nil {
		writeError(w, http.StatusBadRequest, "no_session", "active session required")
		return
	}
	if err := s.store.DeleteOtherSessionsForUser(r.Context(), p.User.ID, p.Session.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "revoke_failed", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.sessions_revoke_others", "", &p.User.ID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSecurityPATList(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	pats, err := s.store.ListPATsByUser(r.Context(), p.User.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list tokens")
		return
	}
	if pats == nil {
		pats = []store.PersonalAccessToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"pats": pats})
}

type createPATRequest struct {
	Name          string   `json:"name"`
	AllowedApps   []string `json:"allowed_apps"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days"`
}

func (s *Server) handleSecurityPATCreate(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if !s.auth.AllowRate("sec_pat_create", p.User.ID.String(), 20, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	if existing, err := s.store.ListPATsByUser(r.Context(), p.User.ID); err == nil {
		active := 0
		for _, item := range existing {
			if item.RevokedAt == nil {
				active++
			}
		}
		if active >= maxActivePATsPerUser {
			writeError(w, http.StatusBadRequest, "pat_limit_reached", "当前账号已达有效访问令牌数量上限")
			return
		}
	}
	var req createPATRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len([]rune(name)) > 80 {
		writeError(w, http.StatusBadRequest, "invalid_name", "token name must be 1 to 80 characters")
		return
	}
	allowedApps, appsOK := sanitizeScopeTokens(req.AllowedApps, 32)
	if !appsOK || len(allowedApps) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_allowed_apps", "至少选择一个合法的应用（最多 32 个）")
		return
	}
	scopes, scopesOK := sanitizeScopeTokens(req.Scopes, 64)
	if !scopesOK || len(scopes) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_scopes", "至少选择一个合法的权限 Scope（最多 64 个）")
		return
	}

	var expiresAt *time.Time
	if req.ExpiresInDays != nil && *req.ExpiresInDays > 0 {
		days := *req.ExpiresInDays
		if days > 3650 {
			days = 3650
		}
		t := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
		expiresAt = &t
	}

	plain, hash, prefix, err := crypto.GenerateRandomToken("cit_pat_", 32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_gen_failed", err.Error())
		return
	}
	pat := store.PersonalAccessToken{
		ID:          uuid.New(),
		UserID:      p.User.ID,
		Name:        name,
		TokenPrefix: prefix,
		TokenHash:   hash,
		AllowedApps: allowedApps,
		Scopes:      scopes,
		ExpiresAt:   expiresAt,
		CreatedAt:   time.Now().UTC(),
	}
	if err := s.store.CreatePAT(r.Context(), pat); err != nil {
		writeError(w, http.StatusInternalServerError, "token_save_failed", err.Error())
		return
	}

	s.recordAudit(r.Context(), r, p.User, "security.pat_create", strings.Join(allowedApps, ","), &p.User.ID, map[string]any{
		"name":         pat.Name,
		"token_prefix": pat.TokenPrefix,
		"allowed_apps": pat.AllowedApps,
		"scopes":       pat.Scopes,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"pat":         pat,
		"plain_token": plain,
	})
}

func (s *Server) handleSecurityPATRevoke(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid token UUID")
		return
	}
	if err := s.store.RevokePAT(r.Context(), id, p.User.ID, time.Now().UTC()); err == store.ErrNotFound {
		writeError(w, http.StatusNotFound, "not_found", "token not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "revoke_failed", err.Error())
		return
	}
	s.recordAudit(r.Context(), r, p.User, "security.pat_revoke", "", &p.User.ID, map[string]any{
		"pat_id": id.String(),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func sanitizeScopeTokens(in []string, maxCount int) ([]string, bool) {
	if len(in) > maxCount*2 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(s) > 64 || strings.ContainsAny(s, ", \t\r\n") {
			return nil, false
		}
		for _, ch := range s {
			if ch < 0x20 || ch == 0x7f {
				return nil, false
			}
		}
		if _, ok := seen[s]; ok {
			continue
		}
		if len(out) >= maxCount {
			return nil, false
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, true
}

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/google/uuid"
)

func (s *Server) revokeAllUserCredentials(ctx context.Context, userID uuid.UUID, now time.Time) {
	_ = s.store.DeleteSessionsByUser(ctx, userID)
	_ = s.store.RevokeOAuthTokensByUser(ctx, userID, now)
	_ = s.store.DeleteOAuthCodesByUser(ctx, userID)
	_ = s.store.RevokePATsByUser(ctx, userID, now)
	s.auth.InvalidatePendingMFAByUser(userID)
}

func (s *Server) revokeExistingRequestSession(ctx context.Context, r *http.Request) {
	if existing, err := s.auth.AuthenticateSession(ctx, r); err == nil && existing != nil && existing.Session != nil {
		_ = s.store.DeleteSession(ctx, existing.Session.ID)
	}
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, err := s.auth.AuthenticateSession(r.Context(), r)
	if err != nil || p == nil || p.User == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
		})
		return
	}
	totpRec, _ := s.store.GetTOTP(r.Context(), p.User.ID)
	passkeys, _ := s.store.ListPasskeys(r.Context(), p.User.ID)
	resp := map[string]any{
		"authenticated": true,
		"csrf_token":    p.Session.CSRFSecret,
		"mfa_verified":  p.Session.MFAVerified,
		"totp_enabled":  totpRec != nil && totpRec.Enabled,
		"passkey_count": len(passkeys),
		"user":          p.User,
	}
	if rawRD := strings.TrimSpace(r.URL.Query().Get("rd")); rawRD != "" {
		resp["redirect_to"] = s.auth.SanitizeReturnURL(r.Context(), rawRD, true)
	}
	writeJSON(w, http.StatusOK, resp)
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	RD       string `json:"rd"`
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid login payload")
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || req.Password == "" || len(email) > 254 || len(req.Password) > 128 {
		writeError(w, http.StatusBadRequest, "missing_credentials", "valid email and password are required")
		return
	}
	ipHash := s.auth.ClientIPHash(r)
	if !s.auth.AllowRate("login_ip", ipHash, 20, 5*time.Minute) ||
		!s.auth.AllowRate("login_ip_email", ipHash+":"+email, 12, 5*time.Minute) ||
		!s.auth.AllowRate("login_email", email, 30, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "登录尝试过于频繁，请稍后再试")
		return
	}

	outcome, err := s.auth.LoginWithPassword(r.Context(), email, req.Password, r)
	if err != nil {
		if !errors.Is(err, auth.ErrUnauthorized) {
			writeInternalError(w, "login_failed", "登录服务暂时不可用，请稍后再试", err)
			return
		}
		s.recordAudit(r.Context(), r, nil, "auth.login_failed", "", nil, map[string]any{
			"email":  truncateAuditStr(email, 254),
			"reason": "invalid_credentials",
		})
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "邮箱或密码错误")
		return
	}

	if outcome.MFARequired {
		s.recordAudit(r.Context(), r, &outcome.User, "auth.login_mfa_required", "", &outcome.User.ID, nil)
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"mfa_required":  true,
			"mfa_token":     outcome.MFAToken,
		})
		return
	}

	s.revokeExistingRequestSession(r.Context(), r)
	s.auth.SetSessionCookie(w, r, outcome.CookieToken, outcome.Session.ExpiresAt)
	s.recordAudit(r.Context(), r, &outcome.User, "auth.login_success", "", &outcome.User.ID, map[string]any{
		"method": "password",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    outcome.Session.CSRFSecret,
		"user":          outcome.User,
		"redirect_to":   s.auth.SanitizeReturnURL(r.Context(), req.RD, false),
	})
}

type mfaVerifyRequest struct {
	MFAToken string `json:"mfa_token"`
	Code     string `json:"code"`
	RD       string `json:"rd"`
}

func (s *Server) handleAuthMFAVerify(w http.ResponseWriter, r *http.Request) {
	var req mfaVerifyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	ipHash := s.auth.ClientIPHash(r)
	tokHash := crypto.HashToken(strings.TrimSpace(req.MFAToken))
	if !s.auth.AllowRate("mfa_ip", ipHash, 20, 5*time.Minute) || !s.auth.AllowRate("mfa_tok", tokHash, 8, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
		return
	}

	outcome, err := s.auth.VerifyMFACode(r.Context(), req.MFAToken, req.Code, r)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
			return
		}
		s.recordAudit(r.Context(), r, nil, "auth.mfa_failed", "", nil, map[string]any{
			"reason": err.Error(),
		})
		writeError(w, http.StatusUnauthorized, "invalid_mfa_code", "验证码或恢复码无效")
		return
	}

	s.revokeExistingRequestSession(r.Context(), r)
	s.auth.SetSessionCookie(w, r, outcome.CookieToken, outcome.Session.ExpiresAt)
	s.recordAudit(r.Context(), r, &outcome.User, "auth.login_success", "", &outcome.User.ID, map[string]any{
		"method": "mfa_totp",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    outcome.Session.CSRFSecret,
		"user":          outcome.User,
		"redirect_to":   s.auth.SanitizeReturnURL(r.Context(), req.RD, false),
	})
}

type passkeyBeginRequest struct {
	Email string `json:"email"`
}

func (s *Server) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	if !s.auth.AllowRate("passkey_begin_ip", s.auth.ClientIPHash(r), 20, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
		return
	}
	var req passkeyBeginRequest
	_ = decodeJSONPermissive(r, &req)
	cid, assertion, err := s.auth.BeginPasskeyLogin(r.Context(), "", r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "passkey_begin_failed", "无法发起 Passkey 登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ceremony_id": cid,
		"options":     assertion,
	})
}

type passkeyFinishRequest struct {
	CeremonyID string          `json:"ceremony_id"`
	Credential json.RawMessage `json:"credential"`
	RD         string          `json:"rd"`
}

func (s *Server) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	if !s.auth.AllowRate("passkey_finish_ip", s.auth.ClientIPHash(r), 20, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
		return
	}
	var req passkeyFinishRequest
	if err := decodeJSON(r, &req); err != nil || req.CeremonyID == "" || len(req.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_json", "ceremony_id and credential are required")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_credential", "无法解析 Passkey 响应数据")
		return
	}
	outcome, err := s.auth.FinishPasskeyLogin(r.Context(), req.CeremonyID, parsed, r)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrPasskeyUnknownCredential):
			s.recordAudit(r.Context(), r, nil, "auth.passkey_failed", "", nil, map[string]any{"reason": "unknown_credential"})
			writeError(w, http.StatusUnauthorized, "passkey_unknown_credential", "该 Passkey 凭证在服务端不存在或已被移除")
		case errors.Is(err, auth.ErrPasskeyCloneDetected):
			s.recordAudit(r.Context(), r, nil, "auth.passkey_clone_detected", "", nil, nil)
			writeError(w, http.StatusUnauthorized, "passkey_clone_detected", "检测到异常验证器计数器，已拒绝登录")
		case errors.Is(err, auth.ErrCeremonyExpired):
			writeError(w, http.StatusUnauthorized, "passkey_ceremony_expired", "Passkey 登录挑战已过期，请重试")
		default:
			s.recordAudit(r.Context(), r, nil, "auth.passkey_failed", "", nil, nil)
			writeError(w, http.StatusUnauthorized, "passkey_failed", "Passkey 验证失败")
		}
		return
	}

	if outcome.MFARequired {
		s.recordAudit(r.Context(), r, &outcome.User, "auth.login_mfa_required", "", &outcome.User.ID, map[string]any{
			"method": "passkey_no_uv",
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"mfa_required":  true,
			"mfa_token":     outcome.MFAToken,
		})
		return
	}

	s.revokeExistingRequestSession(r.Context(), r)
	s.auth.SetSessionCookie(w, r, outcome.CookieToken, outcome.Session.ExpiresAt)
	s.recordAudit(r.Context(), r, &outcome.User, "auth.login_success", "", &outcome.User.ID, map[string]any{
		"method": "passkey",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrf_token":    outcome.Session.CSRFSecret,
		"user":          outcome.User,
		"redirect_to":   s.auth.SanitizeReturnURL(r.Context(), req.RD, false),
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	if p != nil && p.Session != nil {
		_ = s.store.DeleteSession(r.Context(), p.Session.ID)
		s.recordAudit(r.Context(), r, p.User, "auth.logout", "", &p.User.ID, nil)
	}
	s.auth.ClearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLauncher(w http.ResponseWriter, r *http.Request) {
	p := principalFromContext(r.Context())
	apps, err := s.store.ListApps(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load apps")
		return
	}
	grants, err := s.store.ListUserAppGrantsByUser(r.Context(), p.User.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load grants")
		return
	}
	grantByApp := make(map[string]store.UserAppGrant, len(grants))
	for _, g := range grants {
		grantByApp[g.AppID] = g
	}

	type launcherApp struct {
		AppID        string   `json:"app_id"`
		Name         string   `json:"name"`
		Description  string   `json:"description,omitempty"`
		IconURL      string   `json:"icon_url,omitempty"`
		PublicURL    string   `json:"public_url,omitempty"`
		AdminPath    string   `json:"admin_path,omitempty"`
		LoginPolicy  string   `json:"login_policy"`
		HealthStatus string   `json:"health_status"`
		AllowLogin   bool     `json:"allow_login"`
		AllowAdmin   bool     `json:"allow_admin"`
		AppRole      string   `json:"app_role"`
		Permissions  []string `json:"permissions"`
	}

	out := make([]launcherApp, 0, len(apps))
	for _, a := range apps {
		var gPtr *store.UserAppGrant
		if g, ok := grantByApp[a.AppID]; ok {
			cp := g
			gPtr = &cp
		}
		access := auth.EvaluateAppAccess(p.User, &a, gPtr)
		if p.User.GlobalRole != store.GlobalRoleSuperAdmin && !access.AllowAdmin && !access.AllowLogin {
			continue
		}
		adminPath := ""
		if access.AllowAdmin {
			adminPath = a.AdminPath
		}
		out = append(out, launcherApp{
			AppID:        a.AppID,
			Name:         a.Name,
			Description:  a.Description,
			IconURL:      a.IconURL,
			PublicURL:    a.PublicURL,
			AdminPath:    adminPath,
			LoginPolicy:  a.LoginPolicy,
			HealthStatus: s.probeAppHealth(r.Context(), a),
			AllowLogin:   access.AllowLogin,
			AllowAdmin:   access.AllowAdmin,
			AppRole:      access.AppRole,
			Permissions:  access.Permissions,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": out})
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list users")
		return
	}
	grants, err := s.store.ListAllUserAppGrants(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to list grants")
		return
	}
	totpMap, _ := s.store.ListEnabledTOTPUsers(r.Context())
	pkCounts, _ := s.store.CountPasskeysByUser(r.Context())

	grantsByUser := make(map[uuid.UUID]map[string]store.UserAppGrant)
	for _, g := range grants {
		if grantsByUser[g.UserID] == nil {
			grantsByUser[g.UserID] = make(map[string]store.UserAppGrant)
		}
		grantsByUser[g.UserID][g.AppID] = g
	}

	type userRow struct {
		store.User
		TOTPEnabled  bool                          `json:"totp_enabled"`
		PasskeyCount int                           `json:"passkey_count"`
		Grants       map[string]store.UserAppGrant `json:"grants"`
	}
	rows := make([]userRow, 0, len(users))
	for _, u := range users {
		g := grantsByUser[u.ID]
		if g == nil {
			g = map[string]store.UserAppGrant{}
		}
		rows = append(rows, userRow{
			User:         u,
			TOTPEnabled:  totpMap[u.ID],
			PasskeyCount: pkCounts[u.ID],
			Grants:       g,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": rows})
}

type createUserRequest struct {
	Email      string `json:"email"`
	Name       string `json:"name"`
	Password   string `json:"password"`
	GlobalRole string `json:"global_role"`
}

func canManagePrivilegedTarget(actor, target *store.User) bool {
	if actor == nil || target == nil {
		return false
	}
	if actor.GlobalRole == store.GlobalRoleSuperAdmin {
		return true
	}
	if target.GlobalRole == store.GlobalRoleSuperAdmin {
		return false
	}
	if target.GlobalRole == store.GlobalRoleAdmin && target.ID != actor.ID {
		return false
	}
	return true
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	var req createUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	email, emailOK := normalizeAndValidateEmail(req.Email)
	name, nameOK := normalizeAndValidateName(req.Name)
	role := strings.TrimSpace(req.GlobalRole)
	if role == "" {
		role = store.GlobalRoleUser
	}
	if !emailOK || !nameOK {
		writeError(w, http.StatusBadRequest, "invalid_user", "valid email and name (1-80 characters) are required")
		return
	}
	if role != store.GlobalRoleUser && role != store.GlobalRoleAdmin && role != store.GlobalRoleSuperAdmin {
		writeError(w, http.StatusBadRequest, "invalid_role", "global_role must be user, admin, or super_admin")
		return
	}
	if (role == store.GlobalRoleSuperAdmin || role == store.GlobalRoleAdmin) && actor.GlobalRole != store.GlobalRoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可创建管理员或超级管理员账号")
		return
	}

	hash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}

	now := time.Now().UTC()
	created, err := s.store.CreateUser(r.Context(), store.User{
		ID:              uuid.New(),
		Email:           email,
		Name:            name,
		PasswordHash:    hash,
		GlobalRole:      role,
		EmailVerifiedAt: &now,
	})
	if err == store.ErrConflict {
		writeError(w, http.StatusConflict, "email_exists", "该邮箱已被注册")
		return
	}
	if err != nil {
		writeInternalError(w, "create_failed", "创建用户失败，请稍后重试", err)
		return
	}

	if created.GlobalRole == store.GlobalRoleSuperAdmin {
		if apps, err := s.store.ListApps(r.Context()); err == nil {
			for _, a := range apps {
				_ = s.store.EnsureUserAppGrantIfAbsent(r.Context(), store.UserAppGrant{
					UserID:            created.ID,
					AppID:             a.AppID,
					AllowLogin:        true,
					AllowAdmin:        true,
					AppRole:           "admin",
					CustomPermissions: []string{},
					GrantedBy:         &actor.ID,
				})
			}
		}
	}

	s.recordAudit(r.Context(), r, actor, "user.create", "", &created.ID, map[string]any{
		"email":       created.Email,
		"global_role": created.GlobalRole,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"user": created})
}

type updateUserRequest struct {
	Name       *string `json:"name"`
	GlobalRole *string `json:"global_role"`
	Disabled   *bool   `json:"disabled"`
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	targetID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user UUID")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), targetID)
	if err != nil || target == nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if !canManagePrivilegedTarget(actor, target) {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可修改管理员或超级管理员")
		return
	}

	var req updateUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}

	newName := target.Name
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		validatedName, ok := normalizeAndValidateName(*req.Name)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_name", "name must be 1 to 80 printable characters")
			return
		}
		newName = validatedName
	}
	newRole := target.GlobalRole
	if req.GlobalRole != nil {
		rVal := strings.TrimSpace(*req.GlobalRole)
		if rVal != store.GlobalRoleUser && rVal != store.GlobalRoleAdmin && rVal != store.GlobalRoleSuperAdmin {
			writeError(w, http.StatusBadRequest, "invalid_role", "invalid global_role")
			return
		}
		if (rVal == store.GlobalRoleSuperAdmin || rVal == store.GlobalRoleAdmin) && actor.GlobalRole != store.GlobalRoleSuperAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可授予管理员或超级管理员角色")
			return
		}
		if target.ID == actor.ID && rVal != actor.GlobalRole {
			writeError(w, http.StatusBadRequest, "self_demote_forbidden", "不能在控制台修改自身全局角色")
			return
		}
		newRole = rVal
	}
	newDisabled := target.Disabled
	if req.Disabled != nil {
		if target.ID == actor.ID && *req.Disabled {
			writeError(w, http.StatusBadRequest, "self_disable_forbidden", "不能禁用当前正在操作的管理员账号")
			return
		}
		newDisabled = *req.Disabled
	}

	if target.GlobalRole == store.GlobalRoleSuperAdmin && (newRole != store.GlobalRoleSuperAdmin || newDisabled) {
		superCount, cErr := s.store.CountSuperAdmins(r.Context())
		if cErr != nil {
			writeInternalError(w, "internal_error", "无法校验超级管理员数量", cErr)
			return
		}
		if superCount <= 1 {
			writeError(w, http.StatusBadRequest, "last_super_admin", "系统至少需保留一名处于启用状态的超级管理员")
			return
		}
	}

	if err := s.store.UpdateUserAdmin(r.Context(), target.ID, newName, newRole, newDisabled); err != nil {
		writeInternalError(w, "update_failed", "更新用户信息失败", err)
		return
	}
	now := time.Now().UTC()
	if target.GlobalRole == store.GlobalRoleSuperAdmin && newRole != store.GlobalRoleSuperAdmin {
		_ = s.store.RevokeAdminGrantsByUser(r.Context(), target.ID)
		s.revokeAllUserCredentials(r.Context(), target.ID, now)
	} else if newDisabled {
		s.revokeAllUserCredentials(r.Context(), target.ID, now)
	}

	updated, _ := s.store.GetUserByID(r.Context(), target.ID)
	s.recordAudit(r.Context(), r, actor, "user.update", "", &target.ID, map[string]any{
		"name":        newName,
		"global_role": newRole,
		"disabled":    newDisabled,
	})
	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}

type resetPasswordRequest struct {
	Password string `json:"password"`
}

func (s *Server) handleAdminResetUserPassword(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	targetID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user UUID")
		return
	}
	if targetID == actor.ID {
		writeError(w, http.StatusBadRequest, "self_reset_forbidden", "请在个人安全中心修改当前账号密码")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), targetID)
	if err != nil || target == nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if !canManagePrivilegedTarget(actor, target) {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可重置管理员或超级管理员密码")
		return
	}

	var req resetPasswordRequest
	_ = decodeJSONPermissive(r, &req)
	plain := req.Password
	generated := false
	if strings.TrimSpace(plain) == "" {
		plain, err = crypto.GenerateHighEntropyPassword()
		if err != nil {
			writeInternalError(w, "gen_failed", "failed to generate password", err)
			return
		}
		generated = true
	}
	hash, err := crypto.HashPassword(plain)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), target.ID, hash); err != nil {
		writeInternalError(w, "update_failed", "重置密码失败", err)
		return
	}
	s.revokeAllUserCredentials(r.Context(), target.ID, time.Now().UTC())

	s.recordAudit(r.Context(), r, actor, "user.password_reset", "", &target.ID, map[string]any{
		"generated": generated,
	})
	resp := map[string]any{"ok": true}
	if generated {
		resp["temporary_password"] = plain
	}
	writeJSON(w, http.StatusOK, resp)
}

type upsertGrantRequest struct {
	AllowLogin        bool     `json:"allow_login"`
	AllowAdmin        bool     `json:"allow_admin"`
	AppRole           string   `json:"app_role"`
	CustomPermissions []string `json:"custom_permissions"`
}

func (s *Server) handleAdminUpsertGrant(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	targetID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user UUID")
		return
	}
	appID := strings.TrimSpace(chi.URLParam(r, "appID"))
	target, err := s.store.GetUserByID(r.Context(), targetID)
	if err != nil || target == nil {
		writeError(w, http.StatusNotFound, "user_not_found", "user not found")
		return
	}
	if !canManagePrivilegedTarget(actor, target) {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可修改管理员或超级管理员的应用授权")
		return
	}
	if actor.GlobalRole != store.GlobalRoleSuperAdmin && target.ID == actor.ID {
		writeError(w, http.StatusForbidden, "forbidden", "管理员不能修改自身应用权限，请联系超级管理员")
		return
	}
	app, err := s.store.GetAppByID(r.Context(), appID)
	if err != nil || app == nil {
		writeError(w, http.StatusNotFound, "app_not_found", "application not found")
		return
	}

	var req upsertGrantRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	customPerms, ok := sanitizeScopeTokens(req.CustomPermissions, 64)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_permissions", "custom_permissions must contain at most 64 valid permission tokens")
		return
	}
	appRole := strings.TrimSpace(req.AppRole)
	if appRole == "" {
		appRole = "viewer"
	}
	if len(app.DefinedRoles) > 0 {
		validRole := false
		allowedPerms := make(map[string]struct{})
		for _, dr := range app.DefinedRoles {
			if dr.Role == appRole {
				validRole = true
			}
			for _, perm := range dr.Permissions {
				allowedPerms[strings.TrimSpace(perm)] = struct{}{}
			}
		}
		if !validRole {
			writeError(w, http.StatusBadRequest, "invalid_app_role", "selected app_role is not registered in this application's defined_roles")
			return
		}
		if actor.GlobalRole != store.GlobalRoleSuperAdmin {
			for _, cp := range customPerms {
				if _, known := allowedPerms[cp]; !known {
					writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可授予未在应用角色中声明的自定义权限")
					return
				}
			}
		}
	}

	// Non-super_admin admins may only manage non-admin grants on apps where they themselves hold allow_admin.
	if actor.GlobalRole != store.GlobalRoleSuperAdmin {
		actorGrant, gErr := s.store.GetUserAppGrant(r.Context(), actor.ID, app.AppID)
		if gErr != nil {
			writeInternalError(w, "internal_error", "failed to verify actor app grant", gErr)
			return
		}
		actorAccess := auth.EvaluateAppAccess(actor, app, actorGrant)
		if !actorAccess.AllowAdmin {
			writeError(w, http.StatusForbidden, "forbidden", "你没有该应用的管理权限")
			return
		}
		if req.AllowAdmin || appRole == "admin" {
			writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可授予应用管理后台权限")
			return
		}
		for _, cp := range customPerms {
			if cp == "admin:*" || strings.HasPrefix(cp, "admin:") {
				writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可授予管理员通配权限")
				return
			}
		}
	}

	grant, err := s.store.UpsertUserAppGrant(r.Context(), store.UserAppGrant{
		UserID:            target.ID,
		AppID:             app.AppID,
		AllowLogin:        req.AllowLogin,
		AllowAdmin:        req.AllowAdmin,
		AppRole:           appRole,
		CustomPermissions: customPerms,
		GrantedBy:         &actor.ID,
	})
	if err != nil {
		writeInternalError(w, "grant_failed", "保存应用授权失败", err)
		return
	}

	s.recordAudit(r.Context(), r, actor, "grant.update", app.AppID, &target.ID, map[string]any{
		"target_email": target.Email,
		"allow_login":  grant.AllowLogin,
		"allow_admin":  grant.AllowAdmin,
		"app_role":     grant.AppRole,
	})
	writeJSON(w, http.StatusOK, map[string]any{"grant": grant})
}

func (s *Server) handleAdminListApps(w http.ResponseWriter, r *http.Request) {
	apps, err := s.store.ListApps(r.Context())
	if err != nil {
		writeInternalError(w, "internal_error", "failed to list apps", err)
		return
	}
	type appWithHealth struct {
		store.App
		HealthStatus string `json:"health_status"`
	}
	out := make([]appWithHealth, 0, len(apps))
	for _, a := range apps {
		out = append(out, appWithHealth{
			App:          a,
			HealthStatus: s.probeAppHealth(r.Context(), a),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": out})
}

type updateAppPolicyRequest struct {
	LoginPolicy        string `json:"login_policy"`
	RegistrationPolicy string `json:"registration_policy"`
}

func (s *Server) handleAdminUpdateAppPolicy(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	if actor.GlobalRole != store.GlobalRoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可修改应用登录与注册策略")
		return
	}
	appID := strings.TrimSpace(chi.URLParam(r, "appID"))
	var req updateAppPolicyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	policy := strings.TrimSpace(req.LoginPolicy)
	regPolicy := strings.TrimSpace(req.RegistrationPolicy)
	if policy == "" && regPolicy == "" {
		writeError(w, http.StatusBadRequest, "missing_policy", "login_policy or registration_policy is required")
		return
	}
	if policy != "" && policy != store.LoginPolicyOpen && policy != store.LoginPolicyGrantRequired && policy != store.LoginPolicyDisabled {
		writeError(w, http.StatusBadRequest, "invalid_login_policy", "login_policy must be open, grant_required, or disabled")
		return
	}
	if regPolicy != "" && regPolicy != store.RegistrationPolicyOpen && regPolicy != store.RegistrationPolicyDisabled {
		writeError(w, http.StatusBadRequest, "invalid_registration_policy", "registration_policy must be open or disabled")
		return
	}

	app, err := s.store.UpdateAppPolicies(r.Context(), appID, policy, regPolicy)
	if err == store.ErrNotFound {
		writeError(w, http.StatusNotFound, "not_found", "application not found")
		return
	}
	if err != nil {
		writeInternalError(w, "update_failed", "更新应用策略失败", err)
		return
	}

	s.recordAudit(r.Context(), r, actor, "app.policy_update", app.AppID, nil, map[string]any{
		"login_policy":        app.LoginPolicy,
		"registration_policy": app.RegistrationPolicy,
	})
	writeJSON(w, http.StatusOK, map[string]any{"app": app})
}

func (s *Server) effectiveAppDefaults(ctx context.Context) (string, string, string, error) {
	loginDef := strings.ToLower(strings.TrimSpace(s.cfg.DefaultAppLoginPolicy))
	switch loginDef {
	case store.LoginPolicyOpen, store.LoginPolicyGrantRequired, store.LoginPolicyDisabled:
	default:
		loginDef = store.LoginPolicyGrantRequired
	}
	regDef := strings.ToLower(strings.TrimSpace(s.cfg.DefaultAppRegistrationPolicy))
	switch regDef {
	case store.RegistrationPolicyOpen, store.RegistrationPolicyDisabled:
	default:
		regDef = store.RegistrationPolicyDisabled
	}

	source := "config"
	if v, ok, err := s.store.GetSystemSetting(ctx, store.SettingKeyDefaultAppLoginPolicy); err != nil {
		return "", "", "", err
	} else if ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case store.LoginPolicyOpen, store.LoginPolicyGrantRequired, store.LoginPolicyDisabled:
			loginDef = strings.ToLower(strings.TrimSpace(v))
			source = "database"
		}
	}
	if v, ok, err := s.store.GetSystemSetting(ctx, store.SettingKeyDefaultAppRegistrationPolicy); err != nil {
		return "", "", "", err
	} else if ok {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case store.RegistrationPolicyOpen, store.RegistrationPolicyDisabled:
			regDef = strings.ToLower(strings.TrimSpace(v))
			source = "database"
		}
	}
	return loginDef, regDef, source, nil
}

func (s *Server) handleAdminGetAppDefaults(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	loginDef, regDef, source, err := s.effectiveAppDefaults(r.Context())
	if err != nil {
		writeInternalError(w, "load_failed", "加载新应用默认策略失败", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"default_login_policy":        loginDef,
		"default_registration_policy": regDef,
		"source":                      source,
		"can_edit":                    actor.GlobalRole == store.GlobalRoleSuperAdmin,
	})
}

type updateAppDefaultsRequest struct {
	DefaultLoginPolicy        string `json:"default_login_policy"`
	DefaultRegistrationPolicy string `json:"default_registration_policy"`
}

func (s *Server) handleAdminUpdateAppDefaults(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	if actor.GlobalRole != store.GlobalRoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可修改新应用默认策略")
		return
	}
	var req updateAppDefaultsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	loginDef := strings.ToLower(strings.TrimSpace(req.DefaultLoginPolicy))
	regDef := strings.ToLower(strings.TrimSpace(req.DefaultRegistrationPolicy))
	if loginDef == "" && regDef == "" {
		writeError(w, http.StatusBadRequest, "missing_policy", "default_login_policy or default_registration_policy is required")
		return
	}
	curLogin, curReg, _, err := s.effectiveAppDefaults(r.Context())
	if err != nil {
		writeInternalError(w, "load_failed", "加载当前默认策略失败", err)
		return
	}
	if loginDef == "" {
		loginDef = curLogin
	}
	if regDef == "" {
		regDef = curReg
	}
	if loginDef != store.LoginPolicyOpen && loginDef != store.LoginPolicyGrantRequired && loginDef != store.LoginPolicyDisabled {
		writeError(w, http.StatusBadRequest, "invalid_login_policy", "default_login_policy must be open, grant_required, or disabled")
		return
	}
	if regDef != store.RegistrationPolicyOpen && regDef != store.RegistrationPolicyDisabled {
		writeError(w, http.StatusBadRequest, "invalid_registration_policy", "default_registration_policy must be open or disabled")
		return
	}
	if err := s.store.SetSystemSetting(r.Context(), store.SettingKeyDefaultAppLoginPolicy, loginDef); err != nil {
		writeInternalError(w, "update_failed", "保存默认登录策略失败", err)
		return
	}
	if err := s.store.SetSystemSetting(r.Context(), store.SettingKeyDefaultAppRegistrationPolicy, regDef); err != nil {
		writeInternalError(w, "update_failed", "保存默认注册策略失败", err)
		return
	}
	s.recordAudit(r.Context(), r, actor, "settings.app_defaults_update", "", nil, map[string]any{
		"default_login_policy":        loginDef,
		"default_registration_policy": regDef,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"default_login_policy":        loginDef,
		"default_registration_policy": regDef,
		"source":                      "database",
		"can_edit":                    true,
	})
}

type updateAppPortalRequest struct {
	PublicVisible   *bool                `json:"public_visible"`
	PublicSortOrder *int                 `json:"public_sort_order"`
	PublicMeta      *store.AppPublicMeta `json:"public_meta"`
}

func (s *Server) handleAdminUpdateAppPortal(w http.ResponseWriter, r *http.Request) {
	actor := principalFromContext(r.Context()).User
	if actor.GlobalRole != store.GlobalRoleSuperAdmin {
		writeError(w, http.StatusForbidden, "forbidden", "仅 super_admin 可修改应用门户展示配置")
		return
	}
	appID := strings.TrimSpace(chi.URLParam(r, "appID"))
	existing, err := s.store.GetAppByID(r.Context(), appID)
	if err != nil {
		writeInternalError(w, "lookup_failed", "查询应用信息失败", err)
		return
	}
	if existing == nil {
		writeError(w, http.StatusNotFound, "not_found", "application not found")
		return
	}

	var req updateAppPortalRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	if req.PublicVisible == nil && req.PublicSortOrder == nil && req.PublicMeta == nil {
		writeError(w, http.StatusBadRequest, "missing_fields", "public_visible, public_sort_order, or public_meta is required")
		return
	}

	visible := existing.IsPublicVisible()
	if req.PublicVisible != nil {
		visible = *req.PublicVisible
	}
	sortOrder := existing.PublicSortOrder
	if req.PublicSortOrder != nil {
		if *req.PublicSortOrder < -9999 || *req.PublicSortOrder > 9999 {
			writeError(w, http.StatusBadRequest, "invalid_sort_order", "public_sort_order must be between -9999 and 9999")
			return
		}
		sortOrder = *req.PublicSortOrder
	}
	meta := existing.PublicMeta
	if req.PublicMeta != nil {
		accent := strings.ToLower(strings.TrimSpace(req.PublicMeta.Accent))
		if accent != "" && accent != "blue" && accent != "violet" && accent != "teal" && accent != "slate" {
			writeError(w, http.StatusBadRequest, "invalid_accent", "public_meta.accent must be empty or one of blue, violet, teal, slate")
			return
		}
		meta = store.SanitizeAppPublicMeta(*req.PublicMeta)
	}

	app, err := s.store.UpdateAppPortalMeta(r.Context(), appID, visible, sortOrder, meta)
	if err == store.ErrNotFound {
		writeError(w, http.StatusNotFound, "not_found", "application not found")
		return
	}
	if err != nil {
		writeInternalError(w, "update_failed", "更新门户配置失败", err)
		return
	}

	s.recordAudit(r.Context(), r, actor, "app.portal_update", app.AppID, nil, map[string]any{
		"public_visible":    app.IsPublicVisible(),
		"public_sort_order": app.PublicSortOrder,
		"accent":            app.PublicMeta.Accent,
	})
	writeJSON(w, http.StatusOK, map[string]any{"app": app})
}

func (s *Server) handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	offset := 0
	if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
		if n, err := parsePositiveInt(rawLim); err == nil && n <= 200 {
			limit = n
		}
	}
	if rawOff := strings.TrimSpace(q.Get("offset")); rawOff != "" {
		if n, err := parsePositiveInt(rawOff); err == nil {
			offset = n
		}
	}
	items, total, err := s.store.ListAuditLogs(r.Context(), store.AuditQuery{
		Action: strings.TrimSpace(q.Get("action")),
		AppID:  strings.TrimSpace(q.Get("app_id")),
		Query:  strings.TrimSpace(q.Get("q")),
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to load audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func parsePositiveInt(raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, auth.ErrUnauthorized
	}
	return n, nil
}

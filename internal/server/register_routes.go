package server

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/mailer"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/CRACKRAMMER/Citadel/internal/turnstile"
)

type registerContext struct {
	AllowGlobal  bool
	Allowed      bool
	Reason       string
	App          *store.App
	SafeRedirect string
}

type registerSendCodeRequest struct {
	Email          string `json:"email"`
	ClientID       string `json:"client_id"`
	RD             string `json:"rd"`
	TurnstileToken string `json:"turnstile_token"`
}

type registerVerifyRequest struct {
	Email    string `json:"email"`
	Code     string `json:"code"`
	Name     string `json:"name"`
	Password string `json:"password"`
	ClientID string `json:"client_id"`
	RD       string `json:"rd"`
}

type internalRegisterSendCodeRequest struct {
	AppID string `json:"app_id"`
	Email string `json:"email"`
}

type internalRegisterVerifyRequest struct {
	AppID           string `json:"app_id"`
	Email           string `json:"email"`
	Code            string `json:"code"`
	Name            string `json:"name"`
	Password        string `json:"password"`
	IssueOAuthToken bool   `json:"issue_oauth_token"`
}

type passwordResetSendCodeRequest struct {
	Email          string `json:"email"`
	TurnstileToken string `json:"turnstile_token"`
}

type passwordResetConfirmRequest struct {
	Email       string `json:"email"`
	Code        string `json:"code"`
	NewPassword string `json:"new_password"`
}

func (s *Server) otpTimings() (ttl, cooldown time.Duration) {
	ttl = time.Duration(s.cfg.EmailOTPTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	cooldown = time.Duration(s.cfg.EmailOTPCooldownSeconds) * time.Second
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	return ttl, cooldown
}

func (s *Server) turnstilePublicPayload() map[string]any {
	return map[string]any{
		"enabled":  s.turnstile != nil && s.turnstile.Enabled(),
		"site_key": s.turnstileSiteKey(),
	}
}

func (s *Server) turnstileSiteKey() string {
	if s.turnstile == nil || !s.turnstile.Enabled() {
		return ""
	}
	return s.turnstile.SiteKey()
}

func (s *Server) resolveRegisterContext(ctx context.Context, clientID, rd string) registerContext {
	safeRD := s.auth.SanitizeReturnURL(ctx, rd, false)
	cid := strings.TrimSpace(clientID)

	if cid == "" {
		if parsed, err := url.Parse(safeRD); err == nil && path.Clean(parsed.Path) == "/oauth/authorize" {
			cid = strings.TrimSpace(parsed.Query().Get("client_id"))
		}
	}

	var app *store.App
	if cid != "" {
		found, err := s.store.GetAppByOAuthClientID(ctx, cid)
		if err == nil && found != nil {
			app = found
		} else if foundByID, err := s.store.GetAppByID(ctx, cid); err == nil && foundByID != nil {
			app = foundByID
		}
		if app == nil {
			return registerContext{
				AllowGlobal:  s.cfg.AllowRegistration,
				Allowed:      false,
				Reason:       "未找到指定的应用或 OAuth 客户端",
				SafeRedirect: safeRD,
			}
		}
	} else if originRD := s.auth.SanitizeReturnURL(ctx, rd, true); originRD != "/" {
		if u, err := url.Parse(originRD); err == nil && u.Scheme != "" && u.Host != "" {
			origin := strings.ToLower(u.Scheme + "://" + u.Host)
			if apps, err := s.store.ListApps(ctx); err == nil {
				for i := range apps {
					if au, err := url.Parse(apps[i].PublicURL); err == nil && au.Scheme != "" && au.Host != "" {
						if strings.ToLower(au.Scheme+"://"+au.Host) == origin {
							cp := apps[i]
							app = &cp
							break
						}
					}
				}
			}
		}
	}

	if !s.cfg.AllowRegistration {
		return registerContext{
			AllowGlobal:  false,
			Allowed:      false,
			Reason:       "系统当前已关闭公开自助注册",
			App:          app,
			SafeRedirect: safeRD,
		}
	}

	if app != nil {
		if app.LoginPolicy == store.LoginPolicyDisabled {
			return registerContext{
				AllowGlobal:  true,
				Allowed:      false,
				Reason:       "该应用当前已停用登录与注册",
				App:          app,
				SafeRedirect: safeRD,
			}
		}
		if app.RegistrationPolicy != store.RegistrationPolicyOpen {
			return registerContext{
				AllowGlobal:  true,
				Allowed:      false,
				Reason:       "该应用暂未开放自助注册，请联系管理员开通账号",
				App:          app,
				SafeRedirect: safeRD,
			}
		}
	} else if !s.cfg.AllowStandaloneRegistration {
		return registerContext{
			AllowGlobal:  true,
			Allowed:      false,
			Reason:       "请从已开放自助注册的应用入口发起注册，或联系管理员开通账号",
			SafeRedirect: safeRD,
		}
	}

	return registerContext{
		AllowGlobal:  true,
		Allowed:      true,
		App:          app,
		SafeRedirect: safeRD,
	}
}

func normalizeAndValidateEmail(raw string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 || strings.ContainsAny(email, "\r\n\t ") {
		return "", false
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || !strings.EqualFold(parsed.Address, email) {
		return "", false
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at >= len(email)-3 {
		return "", false
	}
	domain := email[at+1:]
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", false
	}
	return email, true
}

func normalizeAndValidateName(raw string) (string, bool) {
	name := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(name)
	if n < 1 || n > 80 {
		return "", false
	}
	for _, ch := range name {
		if ch < 0x20 || ch == 0x7f {
			return "", false
		}
	}
	return name, true
}

func validatePasswordStrength(password string) bool {
	return len(password) >= 8 && len(password) <= 128
}

func normalizeOTPCode(raw string) (string, bool) {
	code := strings.TrimSpace(raw)
	if len(code) != 6 {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

func (s *Server) verifyTurnstileIfEnabled(w http.ResponseWriter, r *http.Request, token, expectedAction string) bool {
	if s.turnstile == nil || !s.turnstile.Enabled() {
		return true
	}
	err := s.turnstile.Verify(r.Context(), token, s.auth.ClientIP(r), expectedAction)
	if err == nil {
		return true
	}
	if errors.Is(err, turnstile.ErrTokenRequired) {
		writeError(w, http.StatusBadRequest, "turnstile_required", "请先完成人机安全验证")
		return false
	}
	writeError(w, http.StatusBadRequest, "turnstile_failed", "人机安全验证未通过，请刷新验证后重试")
	return false
}

func (s *Server) issueAndSendOTP(ctx context.Context, r *http.Request, email, purpose, appName string) (ttl, cooldown time.Duration, err error) {
	if s.mailer == nil || s.mailer.Provider() == "disabled" {
		return 0, 0, mailer.ErrNotConfigured
	}
	ttl, cooldown = s.otpTimings()
	code, err := crypto.GenerateNumericOTP(6)
	if err != nil {
		return 0, 0, err
	}
	now := time.Now().UTC()
	codeHash := crypto.HashEmailOTP(s.cfg.SessionSecret, email, purpose, code)
	if _, err := s.store.IssueEmailVerificationCode(ctx, store.EmailVerificationCode{
		Email:       email,
		Purpose:     purpose,
		CodeHash:    codeHash,
		Attempts:    0,
		MaxAttempts: 5,
		IPHash:      s.auth.ClientIPHash(r),
		ExpiresAt:   now.Add(ttl),
		CreatedAt:   now,
	}, cooldown); err != nil {
		return 0, 0, err
	}
	subject, textBody, htmlBody := mailer.BuildOTPMessageLocalized(s.cfg.EffectiveMailBrandName(), appName, purpose, code, ttl, resolveRequestLang(r))
	if err := s.mailer.Send(ctx, mailer.Message{
		To:       email,
		Subject:  subject,
		TextBody: textBody,
		HTMLBody: htmlBody,
	}); err != nil {
		return 0, 0, err
	}
	return ttl, cooldown, nil
}

func (s *Server) writeSendOTPOutcome(w http.ResponseWriter, r *http.Request, email, purpose, appName string) bool {
	ttl, cooldown, err := s.issueAndSendOTP(r.Context(), r, email, purpose, appName)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrCodeCooldown):
			writeError(w, http.StatusTooManyRequests, "code_cooldown", "发送验证码过于频繁，请 60 秒后重试")
		case errors.Is(err, mailer.ErrNotConfigured):
			writeError(w, http.StatusServiceUnavailable, "mailer_not_configured", "系统邮件服务尚未配置完成，暂时无法发送验证码")
		default:
			writeError(w, http.StatusBadGateway, "mail_send_failed", "验证码邮件发送失败，请稍后重试")
		}
		return false
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sent":               true,
		"expires_in_seconds": int(ttl.Seconds()),
		"cooldown_seconds":   int(cooldown.Seconds()),
	})
	return true
}

func (s *Server) handleAuthRegisterContext(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ctx := s.resolveRegisterContext(r.Context(), q.Get("client_id"), q.Get("rd"))
	ttl, cooldown := s.otpTimings()

	var appPayload any
	if ctx.App != nil {
		appPayload = map[string]any{
			"app_id":              ctx.App.AppID,
			"name":                ctx.App.Name,
			"icon_url":            ctx.App.IconURL,
			"public_url":          ctx.App.PublicURL,
			"login_policy":        ctx.App.LoginPolicy,
			"registration_policy": ctx.App.RegistrationPolicy,
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"allow_registration":   ctx.AllowGlobal,
		"allowed":              ctx.Allowed,
		"reason":               ctx.Reason,
		"mailer_configured":    s.mailer != nil && s.mailer.Provider() != "disabled",
		"turnstile":            s.turnstilePublicPayload(),
		"app":                  appPayload,
		"rd":                   ctx.SafeRedirect,
		"otp_ttl_seconds":      int(ttl.Seconds()),
		"otp_cooldown_seconds": int(cooldown.Seconds()),
	})
}

func (s *Server) handleAuthRegisterSendCode(w http.ResponseWriter, r *http.Request) {
	var req registerSendCodeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	email, ok := normalizeAndValidateEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email", "请输入有效的电子邮箱地址")
		return
	}

	ipHash := s.auth.ClientIPHash(r)
	if !s.auth.AllowRate("reg_send_ip", ipHash, 12, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "请求验证码过于频繁，请稍后再试")
		return
	}

	regCtx := s.resolveRegisterContext(r.Context(), req.ClientID, req.RD)
	if !regCtx.Allowed {
		writeError(w, http.StatusForbidden, "registration_disabled", regCtx.Reason)
		return
	}

	if !s.verifyTurnstileIfEnabled(w, r, req.TurnstileToken, "register_send_code") {
		return
	}
	if s.mailer == nil || s.mailer.Provider() == "disabled" {
		writeError(w, http.StatusServiceUnavailable, "mailer_not_configured", "系统邮件服务尚未配置完成，暂时无法发送验证码")
		return
	}
	if !s.auth.AllowRate("reg_send_email", email, 6, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "请求验证码过于频繁，请稍后再试")
		return
	}

	existing, err := s.store.GetUserByEmail(r.Context(), email)
	if err != nil {
		writeInternalError(w, "internal_error", "查询账号状态失败", err)
		return
	}
	if existing != nil {
		writeError(w, http.StatusConflict, "email_exists", "该邮箱已注册 "+s.brandName()+" 统一账号，请直接登录")
		return
	}

	appName := ""
	targetAppID := ""
	if regCtx.App != nil {
		appName = regCtx.App.Name
		targetAppID = regCtx.App.AppID
	}

	if !s.writeSendOTPOutcome(w, r, email, store.EmailCodePurposeRegister, appName) {
		return
	}
	s.recordAudit(r.Context(), r, nil, "auth.register_code_sent", targetAppID, nil, map[string]any{
		"email": email,
	})
}

func (s *Server) handleAuthRegisterVerify(w http.ResponseWriter, r *http.Request) {
	var req registerVerifyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	email, ok := normalizeAndValidateEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email", "请输入有效的电子邮箱地址")
		return
	}

	ipHash := s.auth.ClientIPHash(r)
	if !s.auth.AllowRate("reg_verify_ip", ipHash, 20, 10*time.Minute) || !s.auth.AllowRate("reg_verify_email", email, 10, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
		return
	}

	regCtx := s.resolveRegisterContext(r.Context(), req.ClientID, req.RD)
	if !regCtx.Allowed {
		writeError(w, http.StatusForbidden, "registration_disabled", regCtx.Reason)
		return
	}

	code, ok := normalizeOTPCode(req.Code)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_code", "请输入 6 位数字验证码")
		return
	}
	name, ok := normalizeAndValidateName(req.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_name", "请输入有效的显示名称（1-80 字符）")
		return
	}
	if !validatePasswordStrength(req.Password) {
		writeError(w, http.StatusBadRequest, "weak_password", "密码长度需为 8 至 128 位字符")
		return
	}

	now := time.Now().UTC()
	codeHash := crypto.HashEmailOTP(s.cfg.SessionSecret, email, store.EmailCodePurposeRegister, code)
	if err := s.store.VerifyAndConsumeEmailCode(r.Context(), email, store.EmailCodePurposeRegister, codeHash, now); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code", "邮箱验证码无效、已过期或尝试次数过多")
		return
	}

	pwHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}

	created, err := s.store.CreateUser(r.Context(), store.User{
		Email:           email,
		Name:            name,
		PasswordHash:    pwHash,
		GlobalRole:      store.GlobalRoleUser,
		Disabled:        false,
		EmailVerifiedAt: &now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "email_exists", "该邮箱已注册 "+s.brandName()+" 统一账号，请直接登录")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create_failed", "创建用户失败，请稍后重试")
		return
	}

	outcome, err := s.auth.IssueSessionOutcome(r.Context(), &created, false, r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session_failed", "账号已创建，但登录会话签发失败，请返回登录页重试")
		return
	}

	targetAppID := ""
	if regCtx.App != nil {
		targetAppID = regCtx.App.AppID
	}
	s.auth.SetSessionCookie(w, r, outcome.CookieToken, outcome.Session.ExpiresAt)
	s.recordAudit(r.Context(), r, &created, "auth.register_success", targetAppID, &created.ID, map[string]any{
		"source": "hosted_web",
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"authenticated": true,
		"csrf_token":    outcome.Session.CSRFSecret,
		"user":          created,
		"redirect_to":   regCtx.SafeRedirect,
	})
}

func (s *Server) handleInternalRegisterSendCode(w http.ResponseWriter, r *http.Request) {
	var req internalRegisterSendCodeRequest
	if err := decodeJSONPermissive(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	appID := strings.ToLower(strings.TrimSpace(req.AppID))
	if appID == "" {
		writeError(w, http.StatusBadRequest, "invalid_app_id", "app_id is required")
		return
	}
	app, err := s.store.GetAppByID(r.Context(), appID)
	if err != nil || app == nil {
		writeError(w, http.StatusNotFound, "app_not_found", "application not found")
		return
	}
	if !s.cfg.AllowRegistration || app.LoginPolicy == store.LoginPolicyDisabled || app.RegistrationPolicy != store.RegistrationPolicyOpen {
		writeError(w, http.StatusForbidden, "registration_disabled", "self-registration is disabled for this application")
		return
	}

	email, ok := normalizeAndValidateEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email", "valid email address is required")
		return
	}
	if !s.auth.AllowRate("internal_reg_email", email, 6, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many verification code requests for this email")
		return
	}

	existing, err := s.store.GetUserByEmail(r.Context(), email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to inspect email")
		return
	}
	if existing != nil {
		writeError(w, http.StatusConflict, "email_exists", "email is already registered")
		return
	}

	if !s.writeSendOTPOutcome(w, r, email, store.EmailCodePurposeRegister, app.Name) {
		return
	}
	s.recordAudit(r.Context(), r, nil, "internal.register_code_sent", app.AppID, nil, map[string]any{
		"email": email,
	})
}

func (s *Server) handleInternalRegisterVerify(w http.ResponseWriter, r *http.Request) {
	var req internalRegisterVerifyRequest
	if err := decodeJSONPermissive(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	appID := strings.ToLower(strings.TrimSpace(req.AppID))
	if appID == "" {
		writeError(w, http.StatusBadRequest, "invalid_app_id", "app_id is required")
		return
	}
	app, err := s.store.GetAppByID(r.Context(), appID)
	if err != nil || app == nil {
		writeError(w, http.StatusNotFound, "app_not_found", "application not found")
		return
	}
	if !s.cfg.AllowRegistration || app.LoginPolicy == store.LoginPolicyDisabled || app.RegistrationPolicy != store.RegistrationPolicyOpen {
		writeError(w, http.StatusForbidden, "registration_disabled", "self-registration is disabled for this application")
		return
	}

	email, ok := normalizeAndValidateEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email", "valid email address is required")
		return
	}
	if !s.auth.AllowRate("internal_reg_verify_email", email, 10, 10*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many verification attempts for this email")
		return
	}
	code, ok := normalizeOTPCode(req.Code)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_code", "6-digit verification code required")
		return
	}
	name, ok := normalizeAndValidateName(req.Name)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_name", "name must be 1 to 80 characters")
		return
	}
	if !validatePasswordStrength(req.Password) {
		writeError(w, http.StatusBadRequest, "weak_password", "password must be 8 to 128 characters")
		return
	}

	now := time.Now().UTC()
	codeHash := crypto.HashEmailOTP(s.cfg.SessionSecret, email, store.EmailCodePurposeRegister, code)
	if err := s.store.VerifyAndConsumeEmailCode(r.Context(), email, store.EmailCodePurposeRegister, codeHash, now); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code", "invalid or expired verification code")
		return
	}

	pwHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}

	created, err := s.store.CreateUser(r.Context(), store.User{
		Email:           email,
		Name:            name,
		PasswordHash:    pwHash,
		GlobalRole:      store.GlobalRoleUser,
		Disabled:        false,
		EmailVerifiedAt: &now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "email_exists", "email is already registered")
		return
	}
	if err != nil {
		writeInternalError(w, "create_failed", "创建用户失败，请稍后重试", err)
		return
	}

	s.recordAudit(r.Context(), r, &created, "internal.register_success", app.AppID, &created.ID, map[string]any{
		"issue_oauth_token": req.IssueOAuthToken,
	})

	access := auth.EvaluateAppAccess(&created, app, nil)
	if req.IssueOAuthToken && access.AllowLogin {
		tokPayload, err := s.issueOAuthTokenPair(r.Context(), r, &created, app, access, []string{"openid", "profile", "email"}, nil, nil)
		if err != nil {
			writeInternalError(w, "token_failed", "user registered, but failed to issue OAuth token", err)
			return
		}
		tokPayload["registered"] = true
		writeJSON(w, http.StatusCreated, tokPayload)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"registered": true,
		"user":       created,
		"app_grant": map[string]any{
			"allow_login": access.AllowLogin,
			"allow_admin": access.AllowAdmin,
			"app_role":    access.AppRole,
			"permissions": access.Permissions,
		},
	})
}

func (s *Server) handleAuthPasswordResetContext(w http.ResponseWriter, _ *http.Request) {
	ttl, cooldown := s.otpTimings()
	writeJSON(w, http.StatusOK, map[string]any{
		"mailer_configured":    s.mailer != nil && s.mailer.Provider() != "disabled",
		"turnstile":            s.turnstilePublicPayload(),
		"otp_ttl_seconds":      int(ttl.Seconds()),
		"otp_cooldown_seconds": int(cooldown.Seconds()),
	})
}

func (s *Server) isEligibleForEmailPasswordReset(ctx context.Context, u *store.User) (bool, string) {
	if u == nil {
		return false, "not_found"
	}
	if u.Disabled {
		return false, "disabled"
	}
	if u.GlobalRole != store.GlobalRoleUser {
		return false, "privileged_role"
	}
	totpRec, err := s.store.GetTOTP(ctx, u.ID)
	if err != nil {
		return false, "totp_lookup_failed"
	}
	if totpRec != nil && totpRec.Enabled {
		return false, "totp_enabled"
	}
	return true, ""
}

func (s *Server) handleAuthPasswordResetSendCode(w http.ResponseWriter, r *http.Request) {
	var req passwordResetSendCodeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	email, ok := normalizeAndValidateEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email", "请输入有效的电子邮箱地址")
		return
	}

	ipHash := s.auth.ClientIPHash(r)
	if !s.auth.AllowRate("pwd_reset_send_ip", ipHash, 10, 15*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}

	if !s.verifyTurnstileIfEnabled(w, r, req.TurnstileToken, "password_reset_send_code") {
		return
	}
	if s.mailer == nil || s.mailer.Provider() == "disabled" {
		writeError(w, http.StatusServiceUnavailable, "mailer_not_configured", "系统邮件服务尚未配置完成，暂时无法发送验证码")
		return
	}

	ttl, cooldown := s.otpTimings()
	if !s.auth.AllowRate("pwd_reset_send_email", email, 5, 15*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "操作过于频繁，请稍后再试")
		return
	}
	// Uniform per-email cooldown applied BEFORE checking account eligibility to prevent enumeration.
	if !s.auth.AllowRate("pwd_reset_cool_email", email, 1, cooldown) {
		writeError(w, http.StatusTooManyRequests, "code_cooldown", "发送验证码过于频繁，请 60 秒后重试")
		return
	}

	u, err := s.store.GetUserByEmail(r.Context(), email)
	if err != nil {
		writeInternalError(w, "internal_error", "查询账号状态失败", err)
		return
	}

	eligible, reason := s.isEligibleForEmailPasswordReset(r.Context(), u)
	if !eligible {
		if u != nil {
			s.recordAudit(r.Context(), r, nil, "auth.password_reset_blocked", "", &u.ID, map[string]any{
				"email":  email,
				"reason": reason,
			})
		}
		// Uniform 200 prevents account, role, or TOTP enumeration.
		writeJSON(w, http.StatusOK, map[string]any{
			"sent":               true,
			"expires_in_seconds": int(ttl.Seconds()),
			"cooldown_seconds":   int(cooldown.Seconds()),
		})
		return
	}

	if !s.writeSendOTPOutcome(w, r, email, store.EmailCodePurposeResetPassword, "") {
		return
	}
	s.recordAudit(r.Context(), r, u, "auth.password_reset_code_sent", "", &u.ID, map[string]any{
		"email": email,
	})
}

func (s *Server) handleAuthPasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req passwordResetConfirmRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	email, ok := normalizeAndValidateEmail(req.Email)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_email", "请输入有效的电子邮箱地址")
		return
	}

	ipHash := s.auth.ClientIPHash(r)
	if !s.auth.AllowRate("pwd_reset_confirm_ip", ipHash, 15, 15*time.Minute) || !s.auth.AllowRate("pwd_reset_confirm_email", email, 10, 15*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "验证尝试过于频繁，请稍后再试")
		return
	}

	code, ok := normalizeOTPCode(req.Code)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_code", "请输入 6 位数字验证码")
		return
	}
	if !validatePasswordStrength(req.NewPassword) {
		writeError(w, http.StatusBadRequest, "weak_password", "新密码长度需为 8 至 128 位字符")
		return
	}

	now := time.Now().UTC()
	codeHash := crypto.HashEmailOTP(s.cfg.SessionSecret, email, store.EmailCodePurposeResetPassword, code)
	if err := s.store.VerifyAndConsumeEmailCode(r.Context(), email, store.EmailCodePurposeResetPassword, codeHash, now); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code", "邮箱验证码无效、已过期或尝试次数过多")
		return
	}

	u, err := s.store.GetUserByEmail(r.Context(), email)
	if err != nil {
		writeInternalError(w, "internal_error", "查询账号状态失败", err)
		return
	}
	eligible, _ := s.isEligibleForEmailPasswordReset(r.Context(), u)
	if !eligible {
		writeError(w, http.StatusForbidden, "reset_not_allowed", "该账号受高权限或双因素认证保护，请通过管理员 CLI 重置密码")
		return
	}

	pwHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.store.UpdateUserPasswordIfResetEligible(r.Context(), u.ID, pwHash); err != nil {
		if errors.Is(err, store.ErrResetNotEligible) {
			writeError(w, http.StatusForbidden, "reset_not_allowed", "该账号受高权限或双因素认证保护，请通过管理员 CLI 重置密码")
			return
		}
		writeInternalError(w, "update_failed", "更新密码失败", err)
		return
	}
	s.revokeAllUserCredentials(r.Context(), u.ID, now)

	s.recordAudit(r.Context(), r, u, "auth.password_reset_success", "", &u.ID, map[string]any{
		"email": email,
	})
	writeJSON(w, http.StatusOK, map[string]any{"reset": true})
}

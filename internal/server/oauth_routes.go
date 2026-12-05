package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/google/uuid"
)

const oauthTokenFamilyMaxAge = 90 * 24 * time.Hour

func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	lang := resolveRequestLang(r)
	isEN := lang == "en"
	tr := func(zh, en string) string {
		if isEN {
			return en
		}
		return zh
	}

	if !s.auth.AllowRate("oauth_authz_ip", s.auth.ClientIPHash(r), 120, 5*time.Minute) {
		s.renderOAuthErrorHTML(w, lang, http.StatusTooManyRequests,
			tr("请求过于频繁", "Too Many Requests"),
			tr("授权请求过于频繁，请稍后再试。", "Too many authorization requests. Please try again later."),
			"/")
		return
	}

	q := r.URL.Query()
	responseType := strings.TrimSpace(q.Get("response_type"))
	clientID := strings.TrimSpace(q.Get("client_id"))
	redirectURI := strings.TrimSpace(q.Get("redirect_uri"))
	scope := strings.TrimSpace(q.Get("scope"))
	state := strings.TrimSpace(q.Get("state"))
	codeChallenge := strings.TrimSpace(q.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(q.Get("code_challenge_method"))

	if responseType != "code" || clientID == "" || redirectURI == "" {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("无效的授权请求", "Invalid Authorization Request"),
			tr("缺少必要参数 response_type=code、client_id 或 redirect_uri。", "Missing required parameters: response_type=code, client_id, or redirect_uri."),
			"/")
		return
	}
	if len(state) > 512 || hasControlChar(state) {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("无效的状态参数", "Invalid State Parameter"),
			tr("state 参数长度超限或包含非法字符。", "The state parameter exceeds length limits or contains invalid characters."),
			"/")
		return
	}
	app, err := s.store.GetAppByOAuthClientID(r.Context(), clientID)
	if err != nil || app == nil {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("未知应用客户端", "Unknown OAuth Client"),
			tr("未找到对应的 OAuth2 Client ID。", "The requested OAuth2 client_id is not registered."),
			"/")
		return
	}
	if !containsExactString(app.OAuthRedirectURIs, redirectURI) {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("回调地址未授权", "Unauthorized Redirect URI"),
			tr("redirect_uri 不在该应用已注册的白名单内，已拒绝跳转。", "The redirect_uri is not on this application's allowed callback list."),
			"/")
		return
	}
	if codeChallenge == "" || codeChallengeMethod != "S256" || len(codeChallenge) > 128 {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("必须使用 PKCE S256", "PKCE S256 Required"),
			tr("仅支持 code_challenge_method=S256 的授权流程。", "Only authorization requests with code_challenge_method=S256 are supported."),
			"/")
		return
	}

	// Authenticate session; if not logged in, redirect to Citadel /login?rd=... or /register?rd=...
	p, err := s.auth.AuthenticateSession(r.Context(), r)
	if err != nil || p == nil || p.User == nil {
		screenHint := strings.ToLower(strings.TrimSpace(q.Get("screen_hint")))
		prompt := strings.ToLower(strings.TrimSpace(q.Get("prompt")))
		if screenHint == "signup" || screenHint == "register" || prompt == "create" {
			cleanQuery := r.URL.Query()
			cleanQuery.Del("screen_hint")
			cleanQuery.Del("prompt")
			cleanURI := r.URL.Path
			if encoded := cleanQuery.Encode(); encoded != "" {
				cleanURI += "?" + encoded
			}
			http.Redirect(w, r, "/register?rd="+url.QueryEscape(cleanURI), http.StatusFound)
			return
		}
		loginURL := "/login?rd=" + url.QueryEscape(r.URL.RequestURI())
		http.Redirect(w, r, loginURL, http.StatusFound)
		return
	}

	grant, err := s.store.GetUserAppGrant(r.Context(), p.User.ID, app.AppID)
	if err != nil {
		s.renderOAuthErrorHTML(w, lang, http.StatusInternalServerError,
			tr("服务异常", "Service Error"),
			tr("无法校验应用授权状态。", "Unable to verify application access grants."),
			"/")
		return
	}
	access := auth.EvaluateAppAccess(p.User, app, grant)

	backURL := app.PublicURL
	if backURL == "" {
		backURL = "/"
	}

	brand := s.brandName()
	if app.LoginPolicy == store.LoginPolicyDisabled {
		s.recordAudit(r.Context(), r, p.User, "oauth.authorize_denied", app.AppID, &p.User.ID, map[string]any{
			"reason": "login_policy_disabled",
		})
		s.renderOAuthErrorHTML(w, lang, http.StatusForbidden,
			tr("该应用当前已关闭前台登录", "Sign-In Disabled for This App"),
			tr("管理员已在 "+brand+" 应用中心禁用 "+app.Name+" 的前台用户登录。", "An administrator has disabled sign-in for "+app.Name+" in "+brand+"."),
			backURL)
		return
	}
	if !access.AllowLogin {
		s.recordAudit(r.Context(), r, p.User, "oauth.authorize_denied", app.AppID, &p.User.ID, map[string]any{
			"reason":       "grant_required",
			"login_policy": app.LoginPolicy,
		})
		s.renderOAuthErrorHTML(w, lang, http.StatusForbidden,
			tr("当前账号未被授予访问权限", "Access Not Granted"),
			tr("你的账号尚未获得登录 "+app.Name+" 的授权，请联系管理员在 "+brand+" 授权矩阵开启 allow_login。", "Your account has not been granted access to "+app.Name+". Please ask an administrator to enable allow_login in "+brand+"."),
			backURL)
		return
	}

	scope, ok := sanitizeOAuthScope(scope, app)
	if !ok {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("无效的授权范围", "Invalid Scope"),
			tr("请求参数 scope 不在允许范围内或格式无效。", "The requested scope parameter is unsupported or malformed."),
			backURL)
		return
	}
	plainCode, codeHash, _, err := crypto.GenerateRandomToken("cit_code_", 24)
	if err != nil {
		s.renderOAuthErrorHTML(w, lang, http.StatusInternalServerError,
			tr("授权码签发失败", "Authorization Code Failed"),
			tr("服务器内部错误。", "Internal server error."),
			"/")
		return
	}

	if err := s.store.CreateOAuthCode(r.Context(), store.OAuthCode{
		CodeHash:            codeHash,
		ClientID:            app.OAuthClientID,
		UserID:              p.User.ID,
		RedirectURI:         redirectURI,
		Scope:               scope,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().UTC().Add(60 * time.Second),
	}); err != nil {
		s.renderOAuthErrorHTML(w, lang, http.StatusInternalServerError,
			tr("授权码存储失败", "Failed to Store Code"),
			tr("服务器内部错误。", "Internal server error."),
			"/")
		return
	}

	s.recordAudit(r.Context(), r, p.User, "oauth.authorize", app.AppID, &p.User.ID, map[string]any{
		"scope": scope,
	})

	cb, err := url.Parse(redirectURI)
	if err != nil {
		s.renderOAuthErrorHTML(w, lang, http.StatusBadRequest,
			tr("回调地址解析失败", "Invalid Redirect URI"),
			tr("redirect_uri 非法。", "Malformed redirect_uri."),
			"/")
		return
	}
	cbQuery := cb.Query()
	cbQuery.Set("code", plainCode)
	if state != "" {
		cbQuery.Set("state", state)
	}
	cb.RawQuery = cbQuery.Encode()
	http.Redirect(w, r, cb.String(), http.StatusFound)
}

type oauthTokenRequest struct {
	GrantType    string `json:"grant_type"`
	ClientID     string `json:"client_id"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
}

func (s *Server) handleInternalOAuthToken(w http.ResponseWriter, r *http.Request) {
	// Protected unconditionally by s.withInternalAuth middleware in server.go.
	s.handleOAuthToken(w, r)
}

func hasSensitiveOAuthQueryParams(r *http.Request) bool {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return false
	}
	q := r.URL.Query()
	for _, k := range []string{"code", "code_verifier", "refresh_token", "token"} {
		if q.Has(k) {
			return true
		}
	}
	return false
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	if hasSensitiveOAuthQueryParams(r) {
		writeError(w, http.StatusBadRequest, "invalid_request", "sensitive OAuth parameters must be sent in the request body")
		return
	}
	if !s.auth.AllowRate("oauth_token_ip", s.auth.ClientIPHash(r), 60, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many token requests")
		return
	}

	var req oauthTokenRequest
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		req.GrantType = strings.TrimSpace(r.PostFormValue("grant_type"))
		req.ClientID = strings.TrimSpace(r.PostFormValue("client_id"))
		req.Code = strings.TrimSpace(r.PostFormValue("code"))
		req.RedirectURI = strings.TrimSpace(r.PostFormValue("redirect_uri"))
		req.CodeVerifier = strings.TrimSpace(r.PostFormValue("code_verifier"))
		req.RefreshToken = strings.TrimSpace(r.PostFormValue("refresh_token"))
	} else {
		if err := decodeJSONPermissive(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
			return
		}
	}

	switch req.GrantType {
	case "authorization_code":
		s.exchangeAuthorizationCode(w, r, req)
	case "refresh_token":
		s.exchangeRefreshToken(w, r, req)
	default:
		writeError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
	}
}

func (s *Server) exchangeAuthorizationCode(w http.ResponseWriter, r *http.Request, req oauthTokenRequest) {
	if req.ClientID == "" || req.Code == "" || req.RedirectURI == "" || req.CodeVerifier == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "client_id, code, redirect_uri, and code_verifier are required")
		return
	}
	app, err := s.store.GetAppByOAuthClientID(r.Context(), req.ClientID)
	if err != nil || app == nil {
		writeError(w, http.StatusBadRequest, "invalid_client", "unknown client_id")
		return
	}

	now := time.Now().UTC()
	codeRow, err := s.store.ConsumeOAuthCode(r.Context(), crypto.HashToken(req.Code), now)
	if err != nil || codeRow == nil {
		writeError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid, expired, or already used")
		return
	}
	if codeRow.ClientID != app.OAuthClientID || codeRow.RedirectURI != req.RedirectURI {
		writeError(w, http.StatusBadRequest, "invalid_grant", "client_id or redirect_uri mismatch")
		return
	}
	if !crypto.VerifyPKCES256(req.CodeVerifier, codeRow.CodeChallenge) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "PKCE code_verifier mismatch")
		return
	}

	user, err := s.store.GetUserByID(r.Context(), codeRow.UserID)
	if err != nil || user == nil || user.Disabled {
		writeError(w, http.StatusForbidden, "access_denied", "user disabled or unavailable")
		return
	}
	grant, err := s.store.GetUserAppGrant(r.Context(), user.ID, app.AppID)
	if err != nil {
		writeInternalError(w, "internal_error", "failed to query app grant", err)
		return
	}
	access := auth.EvaluateAppAccess(user, app, grant)
	if !access.AllowLogin {
		writeError(w, http.StatusForbidden, "access_denied", "foreground login disabled or ungranted for this user")
		return
	}

	scopes := strings.Fields(codeRow.Scope)
	if len(scopes) == 0 {
		scopes = []string{"profile", "email"}
	}
	familyID := uuid.New()
	familyExp := now.Add(oauthTokenFamilyMaxAge)
	s.mintAndReturnOAuthTokens(w, r, user, app, access, scopes, &familyID, &familyExp)
}

func (s *Server) exchangeRefreshToken(w http.ResponseWriter, r *http.Request, req oauthTokenRequest) {
	if req.RefreshToken == "" || req.ClientID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "client_id and refresh_token are required")
		return
	}
	app, err := s.store.GetAppByOAuthClientID(r.Context(), req.ClientID)
	if err != nil || app == nil {
		writeError(w, http.StatusBadRequest, "invalid_client", "unknown client_id")
		return
	}
	now := time.Now().UTC()
	existing, err := s.store.ConsumeOAuthRefreshToken(r.Context(), crypto.HashToken(req.RefreshToken), app.AppID, now)
	if errors.Is(err, store.ErrRefreshTokenReused) {
		if existing != nil {
			u, _ := s.store.GetUserByID(r.Context(), existing.UserID)
			meta := map[string]any{"token_id": existing.ID.String()}
			if existing.FamilyID != nil {
				meta["family_id"] = existing.FamilyID.String()
			}
			s.recordAudit(r.Context(), r, u, "oauth.refresh_reuse_detected", app.AppID, &existing.UserID, meta)
		}
		writeError(w, http.StatusBadRequest, "invalid_grant", "refresh_token reuse detected; session family revoked")
		return
	}
	if err != nil {
		writeInternalError(w, "internal_error", "failed to rotate refresh token", err)
		return
	}
	if existing == nil {
		writeError(w, http.StatusBadRequest, "invalid_grant", "refresh_token invalid or expired")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), existing.UserID)
	if err != nil || user == nil || user.Disabled {
		writeError(w, http.StatusForbidden, "access_denied", "user disabled")
		return
	}
	grant, err := s.store.GetUserAppGrant(r.Context(), user.ID, app.AppID)
	if err != nil {
		writeInternalError(w, "internal_error", "failed to query app grant", err)
		return
	}
	access := auth.EvaluateAppAccess(user, app, grant)
	if !access.AllowLogin {
		writeError(w, http.StatusForbidden, "access_denied", "foreground login disabled or ungranted for this user")
		return
	}
	familyID := existing.FamilyID
	if familyID == nil {
		id := uuid.New()
		familyID = &id
	}
	familyExp := existing.FamilyExpiresAt
	if familyExp == nil {
		exp := existing.CreatedAt.Add(oauthTokenFamilyMaxAge)
		familyExp = &exp
	}
	if !familyExp.After(now) {
		writeError(w, http.StatusBadRequest, "invalid_grant", "refresh_token family expired; please sign in again")
		return
	}
	s.mintAndReturnOAuthTokens(w, r, user, app, access, existing.Scopes, familyID, familyExp)
}

func (s *Server) issueOAuthTokenPair(ctx context.Context, r *http.Request, user *store.User, app *store.App, access auth.AppAccess, scopes []string, familyID *uuid.UUID, familyExpiresAt *time.Time) (map[string]any, error) {
	accessPlain, accessHash, _, err := crypto.GenerateRandomToken("cit_at_", 32)
	if err != nil {
		return nil, err
	}
	refreshPlain, refreshHash, _, err := crypto.GenerateRandomToken("cit_rt_", 32)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	if familyID == nil {
		id := uuid.New()
		familyID = &id
	}
	if familyExpiresAt == nil {
		exp := now.Add(oauthTokenFamilyMaxAge)
		familyExpiresAt = &exp
	}
	accessExp := now.Add(1 * time.Hour)
	refreshExp := now.Add(30 * 24 * time.Hour)
	if refreshExp.After(*familyExpiresAt) {
		refreshExp = *familyExpiresAt
	}

	if err := s.store.CreateOAuthToken(ctx, store.OAuthToken{
		ID:               uuid.New(),
		UserID:           user.ID,
		AppID:            app.AppID,
		AccessTokenHash:  accessHash,
		RefreshTokenHash: refreshHash,
		Scopes:           scopes,
		ExpiresAt:        accessExp,
		RefreshExpiresAt: &refreshExp,
		FamilyID:         familyID,
		FamilyExpiresAt:  familyExpiresAt,
		CreatedAt:        now,
	}); err != nil {
		return nil, err
	}

	s.recordAudit(ctx, r, user, "oauth.token_issued", app.AppID, &user.ID, map[string]any{
		"scopes": scopes,
	})

	return map[string]any{
		"access_token":  accessPlain,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": refreshPlain,
		"scope":         strings.Join(scopes, " "),
		"user": map[string]any{
			"id":          user.ID.String(),
			"email":       user.Email,
			"name":        user.Name,
			"avatar_url":  user.AvatarURL,
			"global_role": user.GlobalRole,
		},
		"app_grant": map[string]any{
			"allow_login": access.AllowLogin,
			"allow_admin": access.AllowAdmin,
			"app_role":    access.AppRole,
			"permissions": access.Permissions,
		},
	}, nil
}

func (s *Server) mintAndReturnOAuthTokens(w http.ResponseWriter, r *http.Request, user *store.User, app *store.App, access auth.AppAccess, scopes []string, familyID *uuid.UUID, familyExpiresAt *time.Time) {
	payload, err := s.issueOAuthTokenPair(r.Context(), r, user, app, access, scopes, familyID, familyExpiresAt)
	if err != nil {
		writeInternalError(w, "token_failed", "failed to issue oauth token", err)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

type oauthRevokeRequest struct {
	Token         string `json:"token"`
	TokenTypeHint string `json:"token_type_hint"`
	ClientID      string `json:"client_id"`
}

// handleOAuthRevoke implements RFC 7009 token revocation for public PKCE OAuth clients.
func (s *Server) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	if hasSensitiveOAuthQueryParams(r) {
		writeError(w, http.StatusBadRequest, "invalid_request", "token must be sent in the request body")
		return
	}
	if !s.auth.AllowRate("oauth_revoke_ip", s.auth.ClientIPHash(r), 60, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many revoke requests")
		return
	}

	var req oauthRevokeRequest
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		if err := r.ParseForm(); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		req.Token = strings.TrimSpace(r.PostFormValue("token"))
		req.TokenTypeHint = strings.TrimSpace(r.PostFormValue("token_type_hint"))
		req.ClientID = strings.TrimSpace(r.PostFormValue("client_id"))
	} else {
		if err := decodeJSONPermissive(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
			return
		}
		req.Token = strings.TrimSpace(req.Token)
		req.TokenTypeHint = strings.TrimSpace(req.TokenTypeHint)
		req.ClientID = strings.TrimSpace(req.ClientID)
	}

	if req.Token == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}

	var clientApp *store.App
	if req.ClientID != "" {
		app, err := s.store.GetAppByOAuthClientID(r.Context(), req.ClientID)
		if err != nil || app == nil {
			writeError(w, http.StatusBadRequest, "invalid_client", "unknown client_id")
			return
		}
		clientApp = app
	}

	hash := crypto.HashToken(req.Token)
	hint := ""
	switch strings.ToLower(req.TokenTypeHint) {
	case "access_token", "refresh_token":
		hint = strings.ToLower(req.TokenTypeHint)
	}
	tryRefreshFirst := hint == "refresh_token" || (hint == "" && strings.HasPrefix(req.Token, "cit_rt_"))

	var tok *store.OAuthToken
	if tryRefreshFirst {
		tok, _ = s.store.GetOAuthTokenByRefreshHash(r.Context(), hash)
		if tok == nil {
			tok, _ = s.store.GetOAuthTokenByAccessHash(r.Context(), hash)
		}
	} else {
		tok, _ = s.store.GetOAuthTokenByAccessHash(r.Context(), hash)
		if tok == nil {
			tok, _ = s.store.GetOAuthTokenByRefreshHash(r.Context(), hash)
		}
	}

	if tok != nil && tok.RevokedAt == nil {
		if clientApp == nil || tok.AppID == clientApp.AppID {
			now := time.Now().UTC()
			if err := s.store.RevokeOAuthToken(r.Context(), tok.ID, now); err != nil {
				writeInternalError(w, "server_error", "failed to revoke token", err)
				return
			}
			user, _ := s.store.GetUserByID(r.Context(), tok.UserID)
			s.recordAudit(r.Context(), r, user, "oauth.token_revoked", tok.AppID, &tok.UserID, map[string]any{
				"token_id":        tok.ID.String(),
				"token_type_hint": hint,
			})
		}
	}

	// RFC 7009 §2.2: respond 200 OK whether the token was valid, already revoked, or unknown.
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) handleOAuthUserinfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
		return
	}
	if !s.auth.AllowRate("oauth_userinfo_ip", s.auth.ClientIPHash(r), 120, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many userinfo requests")
		return
	}
	bearer := extractBearerToken(r.Header.Get("Authorization"))
	if !strings.HasPrefix(bearer, "cit_at_") {
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid OAuth access token required")
		return
	}
	now := time.Now().UTC()
	tok, err := s.store.GetOAuthTokenByAccessHash(r.Context(), crypto.HashToken(bearer))
	if err != nil || tok == nil || tok.RevokedAt != nil || now.After(tok.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "token invalid, expired, or revoked")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), tok.UserID)
	if err != nil || user == nil || user.Disabled {
		writeError(w, http.StatusUnauthorized, "unauthorized", "user disabled or unavailable")
		return
	}
	app, err := s.store.GetAppByID(r.Context(), tok.AppID)
	if err != nil || app == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "application unavailable")
		return
	}
	grant, err := s.store.GetUserAppGrant(r.Context(), user.ID, app.AppID)
	if err != nil {
		writeInternalError(w, "internal_error", "failed to query app grant", err)
		return
	}
	access := auth.EvaluateAppAccess(user, app, grant)
	if !access.AllowLogin {
		writeError(w, http.StatusForbidden, "access_denied", "foreground login disabled or ungranted for this user")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"sub":         user.ID.String(),
		"id":          user.ID.String(),
		"email":       user.Email,
		"name":        user.Name,
		"avatar_url":  user.AvatarURL,
		"global_role": user.GlobalRole,
		"app_id":      app.AppID,
		"app_grant": map[string]any{
			"allow_login": access.AllowLogin,
			"allow_admin": access.AllowAdmin,
			"app_role":    access.AppRole,
			"permissions": access.Permissions,
		},
	})
}

func (s *Server) handleOAuthLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	rawRD := strings.TrimSpace(r.URL.Query().Get("rd"))
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		if formRD := strings.TrimSpace(r.PostFormValue("rd")); formRD != "" {
			rawRD = formRD
		}
	}
	target := "/login"
	if rawRD != "" {
		target = s.auth.SanitizeReturnURL(r.Context(), rawRD, true)
	}

	p, err := s.auth.AuthenticateSession(r.Context(), r)
	if err != nil || p == nil || p.Session == nil {
		s.auth.ClearSessionCookie(w, r)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	// GET renders a same-origin CSRF-protected confirmation form so third-party pages cannot force logout via GET CSRF.
	if r.Method == http.MethodGet {
		s.renderOAuthLogoutConfirmHTML(w, resolveRequestLang(r), p.User.Email, p.Session.CSRFSecret, target)
		return
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !s.auth.IsAllowedSelfOrigin(origin, r) {
		writeError(w, http.StatusForbidden, "origin_forbidden", "cross-origin logout rejected")
		return
	}
	gotCSRF := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if gotCSRF == "" {
		gotCSRF = strings.TrimSpace(r.PostFormValue("csrf_token"))
	}
	if gotCSRF == "" || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(p.Session.CSRFSecret)) != 1 {
		writeError(w, http.StatusForbidden, "csrf_failed", "invalid or missing CSRF token")
		return
	}

	_ = s.store.DeleteSession(r.Context(), p.Session.ID)
	s.recordAudit(r.Context(), r, p.User, "auth.logout", "", &p.User.ID, map[string]any{"via": "oauth_logout"})
	s.auth.ClearSessionCookie(w, r)
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) renderOAuthLogoutConfirmHTML(w http.ResponseWriter, lang, email, csrfToken, target string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	safeBrand := html.EscapeString(s.brandName())
	safeEmail := html.EscapeString(email)
	safeCSRF := html.EscapeString(csrfToken)
	safeTarget := html.EscapeString(sanitizeSafeBackHref(target))
	htmlLang := "zh-CN"
	title := "确认退出登录"
	detail := "即将退出当前统一账号会话：" + safeEmail + "。"
	confirmLabel := "确认退出"
	cancelLabel := "取消"
	if lang == "en" {
		htmlLang = "en"
		title = "Confirm Sign Out"
		detail = "You are about to sign out of " + safeEmail + "."
		confirmLabel = "Sign Out"
		cancelLabel = "Cancel"
	}
	body := `<!doctype html>
<html lang="` + htmlLang + `">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>` + title + ` - ` + safeBrand + `</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b0f17; color: #f1f5f9; padding: 24px; }
  @media (prefers-color-scheme: light) { body { background: #f8fafc; color: #0f172a; } .card { background: #ffffff !important; border-color: #cbd5e1 !important; } p { color: #475569 !important; } }
  .card { max-width: 440px; width: 100%; padding: 28px; border-radius: 14px; background: #111827; border: 1px solid #1f2937; box-shadow: 0 12px 32px rgba(0,0,0,0.2); }
  h1 { margin: 0 0 10px; font-size: 1.25rem; }
  p { margin: 0 0 22px; line-height: 1.6; color: #94a3b8; font-size: 0.95rem; word-break: break-all; }
  .actions { display: flex; gap: 12px; flex-wrap: wrap; }
  button.btn, a.btn { display: inline-block; padding: 10px 18px; border-radius: 8px; text-decoration: none; font-weight: 600; font-size: 0.9rem; cursor: pointer; border: none; }
  button.btn { background: #dc2626; color: #fff; }
  a.btn.sec { background: transparent; border: 1px solid #475569; color: inherit; }
</style>
</head>
<body>
  <main class="card">
    <h1>` + title + `</h1>
    <p>` + detail + `</p>
    <form method="POST" action="/oauth/logout" class="actions">
      <input type="hidden" name="csrf_token" value="` + safeCSRF + `">
      <input type="hidden" name="rd" value="` + safeTarget + `">
      <button type="submit" class="btn">` + confirmLabel + `</button>
      <a class="btn sec" href="/">` + cancelLabel + `</a>
    </form>
  </main>
</body>
</html>`
	_, _ = w.Write([]byte(body))
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func sanitizeOAuthScope(raw string, app *store.App) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "profile email", true
	}
	if len(trimmed) > 256 || hasControlChar(trimmed) {
		return "", false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 || len(fields) > 16 {
		return "", false
	}
	allowed := map[string]struct{}{
		"openid":         {},
		"profile":        {},
		"email":          {},
		"offline_access": {},
	}
	if app != nil {
		for _, role := range app.DefinedRoles {
			for _, perm := range role.Permissions {
				p := strings.TrimSpace(perm)
				if p == "" || p == "admin:*" || strings.HasPrefix(p, "admin:") {
					continue
				}
				allowed[p] = struct{}{}
			}
		}
	}

	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if len(f) > 64 {
			return "", false
		}
		if _, ok := allowed[f]; !ok {
			return "", false
		}
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return strings.Join(out, " "), true
}

func containsExactString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func sanitizeSafeBackHref(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return "/"
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	if strings.HasPrefix(s, "/") {
		if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
			return "/"
		}
		return s
	}
	u, err := url.Parse(s)
	if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
		return u.String()
	}
	return "/"
}

func (s *Server) renderOAuthErrorHTML(w http.ResponseWriter, lang string, status int, title, detail, backHref string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	safeTitle := html.EscapeString(title)
	safeDetail := html.EscapeString(detail)
	safeBack := html.EscapeString(sanitizeSafeBackHref(backHref))
	safeBrand := html.EscapeString(s.brandName())
	htmlLang := "zh-CN"
	backLabel := "返回应用"
	consoleLabel := safeBrand + " 控制台"
	if lang == "en" {
		htmlLang = "en"
		backLabel = "Back to App"
		consoleLabel = safeBrand + " Console"
	}
	body := `<!doctype html>
<html lang="` + htmlLang + `">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>` + safeTitle + ` - ` + safeBrand + `</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b0f17; color: #f1f5f9; padding: 24px; }
  @media (prefers-color-scheme: light) { body { background: #f8fafc; color: #0f172a; } .card { background: #ffffff !important; border-color: #cbd5e1 !important; } p { color: #475569 !important; } }
  .card { max-width: 460px; width: 100%; padding: 28px; border-radius: 14px; background: #111827; border: 1px solid #1f2937; box-shadow: 0 12px 32px rgba(0,0,0,0.2); }
  h1 { margin: 0 0 10px; font-size: 1.25rem; }
  p { margin: 0 0 20px; line-height: 1.6; color: #94a3b8; font-size: 0.95rem; }
  .actions { display: flex; gap: 12px; flex-wrap: wrap; }
  a.btn { display: inline-block; padding: 10px 16px; border-radius: 8px; text-decoration: none; font-weight: 600; font-size: 0.9rem; background: #2563eb; color: #fff; }
  a.btn.sec { background: transparent; border: 1px solid #475569; color: inherit; }
</style>
</head>
<body>
  <main class="card">
    <h1>` + safeTitle + `</h1>
    <p>` + safeDetail + `</p>
    <div class="actions">
      <a class="btn" href="` + safeBack + `">` + backLabel + `</a>
      <a class="btn sec" href="/">` + consoleLabel + `</a>
    </div>
  </main>
</body>
</html>`
	_, _ = w.Write([]byte(body))
}

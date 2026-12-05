package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/config"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
)

var validAppIDRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

var (
	verifyAuditMu   sync.Mutex
	verifyAuditSeen = make(map[string]time.Time)
)

type registerAppRequest struct {
	AppID                  string                    `json:"app_id"`
	Name                   string                    `json:"name"`
	Description            string                    `json:"description"`
	IconURL                string                    `json:"icon_url"`
	PublicURL              string                    `json:"public_url"`
	APIOrigin              string                    `json:"api_origin"`
	AdminPath              string                    `json:"admin_path"`
	UpstreamURL            string                    `json:"upstream_url"`
	HealthURL              string                    `json:"health_url"`
	LoginPolicy            string                    `json:"login_policy"`
	RegistrationPolicy     string                    `json:"registration_policy"`
	LegacyTokenPassthrough bool                      `json:"legacy_token_passthrough"`
	OAuthRedirectURIs      []string                  `json:"oauth_redirect_uris"`
	DefinedRoles           []store.AppRoleDefinition `json:"defined_roles"`
	PublicVisible          *bool                     `json:"public_visible"`
	PublicSortOrder        *int                      `json:"public_sort_order"`
	PublicMeta             *store.AppPublicMeta      `json:"public_meta"`
	PreservePolicy         *bool                     `json:"preserve_policy"`
}

func (s *Server) handleInternalAppRegister(w http.ResponseWriter, r *http.Request) {
	var req registerAppRequest
	if err := decodeJSONPermissive(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	appID := strings.ToLower(strings.TrimSpace(req.AppID))
	if !validAppIDRegex.MatchString(appID) {
		writeError(w, http.StatusBadRequest, "invalid_app_id", "app_id must match [a-z0-9][a-z0-9_-]{1,62}")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "invalid_name", "name is required")
		return
	}
	upstream := strings.TrimRight(strings.TrimSpace(req.UpstreamURL), "/")
	if uu, err := url.Parse(upstream); err != nil || (uu.Scheme != "http" && uu.Scheme != "https") || uu.Host == "" {
		writeError(w, http.StatusBadRequest, "invalid_upstream_url", "upstream_url must be a valid http/https URL")
		return
	}
	validateOptionalHTTPURL := func(raw string) (string, bool) {
		s := strings.TrimRight(strings.TrimSpace(raw), "/")
		if s == "" {
			return "", true
		}
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", false
		}
		return s, true
	}
	publicURL, ok := validateOptionalHTTPURL(req.PublicURL)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_public_url", "public_url must be empty or a valid http/https URL")
		return
	}
	apiOrigin, ok := validateOptionalHTTPURL(req.APIOrigin)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_api_origin", "api_origin must be empty or a valid http/https URL")
		return
	}
	healthURL, ok := validateOptionalHTTPURL(req.HealthURL)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_health_url", "health_url must be empty or a valid http/https URL")
		return
	}
	iconURL := config.SanitizeBrandLogoURL(req.IconURL)
	adminPath := strings.TrimSpace(req.AdminPath)
	if adminPath != "" {
		if len(adminPath) > 128 || !strings.HasPrefix(adminPath, "/") || strings.HasPrefix(adminPath, "//") || strings.ContainsRune(adminPath, '\\') {
			writeError(w, http.StatusBadRequest, "invalid_admin_path", "admin_path must be empty or a safe relative path starting with /")
			return
		}
		for _, ch := range adminPath {
			if ch < 0x20 || ch == 0x7f {
				writeError(w, http.StatusBadRequest, "invalid_admin_path", "admin_path contains invalid control characters")
				return
			}
		}
	}
	cleanRedirects := make([]string, 0, len(req.OAuthRedirectURIs))
	for _, rawURI := range req.OAuthRedirectURIs {
		uStr := strings.TrimSpace(rawURI)
		if uStr == "" {
			continue
		}
		if len(uStr) > 512 {
			writeError(w, http.StatusBadRequest, "invalid_redirect_uri", "oauth_redirect_uri exceeds maximum length")
			return
		}
		for _, ch := range uStr {
			if ch < 0x20 || ch == 0x7f {
				writeError(w, http.StatusBadRequest, "invalid_redirect_uri", "oauth_redirect_uri contains control characters")
				return
			}
		}
		parsedURI, err := url.Parse(uStr)
		if err != nil || parsedURI.Scheme == "" {
			writeError(w, http.StatusBadRequest, "invalid_redirect_uri", "oauth_redirect_uri must be a valid URI with scheme")
			return
		}
		switch strings.ToLower(parsedURI.Scheme) {
		case "javascript", "data", "vbscript", "file":
			writeError(w, http.StatusBadRequest, "invalid_redirect_uri", "forbidden oauth_redirect_uri scheme")
			return
		}
		cleanRedirects = append(cleanRedirects, uStr)
	}

	policy := strings.TrimSpace(req.LoginPolicy)
	if policy == "" {
		policy = store.LoginPolicyOpen
	}
	if policy != store.LoginPolicyOpen && policy != store.LoginPolicyGrantRequired && policy != store.LoginPolicyDisabled {
		writeError(w, http.StatusBadRequest, "invalid_login_policy", "login_policy must be open, grant_required, or disabled")
		return
	}
	regPolicy := strings.TrimSpace(req.RegistrationPolicy)
	if regPolicy == "" {
		regPolicy = store.RegistrationPolicyDisabled
	}
	if regPolicy != store.RegistrationPolicyOpen && regPolicy != store.RegistrationPolicyDisabled {
		writeError(w, http.StatusBadRequest, "invalid_registration_policy", "registration_policy must be open or disabled")
		return
	}

	preservePolicy := true
	if req.PreservePolicy != nil && !*req.PreservePolicy {
		preservePolicy = false
	}

	sortOrder := 0
	if req.PublicSortOrder != nil {
		sortOrder = *req.PublicSortOrder
	}
	var pubMeta store.AppPublicMeta
	if req.PublicMeta != nil {
		pubMeta = store.SanitizeAppPublicMeta(*req.PublicMeta)
	}

	saved, err := s.store.RegisterApp(r.Context(), store.App{
		AppID:                  appID,
		Name:                   strings.TrimSpace(req.Name),
		Description:            strings.TrimSpace(req.Description),
		IconURL:                iconURL,
		PublicURL:              publicURL,
		APIOrigin:              apiOrigin,
		AdminPath:              adminPath,
		UpstreamURL:            upstream,
		HealthURL:              healthURL,
		LoginPolicy:            policy,
		RegistrationPolicy:     regPolicy,
		LegacyTokenPassthrough: req.LegacyTokenPassthrough,
		OAuthClientID:          "cit_app_" + appID,
		OAuthRedirectURIs:      cleanRedirects,
		DefinedRoles:           req.DefinedRoles,
		PublicVisible:          req.PublicVisible,
		PublicSortOrder:        sortOrder,
		PublicMeta:             pubMeta,
	}, preservePolicy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "register_failed", err.Error())
		return
	}

	// Ensure super_admins hold explicit default admin grant rows for visibility in matrix.
	if users, err := s.store.ListUsers(r.Context()); err == nil {
		for _, u := range users {
			if u.GlobalRole == store.GlobalRoleSuperAdmin {
				_ = s.store.EnsureUserAppGrantIfAbsent(r.Context(), store.UserAppGrant{
					UserID:            u.ID,
					AppID:             saved.AppID,
					AllowLogin:        true,
					AllowAdmin:        true,
					AppRole:           "admin",
					CustomPermissions: []string{},
				})
			}
		}
	}

	s.recordAudit(r.Context(), r, nil, "app.register", saved.AppID, nil, map[string]any{
		"name":         saved.Name,
		"admin_path":   saved.AdminPath,
		"login_policy": saved.LoginPolicy,
	})

	regAt := time.Now().UTC()
	if saved.LastRegisteredAt != nil {
		regAt = *saved.LastRegisteredAt
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"app_id":          saved.AppID,
		"oauth_client_id": saved.OAuthClientID,
		"login_policy":    saved.LoginPolicy,
		"registered_at":   regAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleInternalAuthVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !isLoopbackOrPrivatePeer(r) && !crypto.ConstantTimeEqual(strings.TrimSpace(r.Header.Get("X-Citadel-Internal-Secret")), s.cfg.InternalSecret) {
		writeError(w, http.StatusForbidden, "forbidden", "internal endpoint access restricted")
		return
	}

	appID := strings.TrimSpace(r.URL.Query().Get("app_id"))
	if appID == "" {
		writeError(w, http.StatusBadRequest, "missing_app_id", "app_id query parameter is required")
		return
	}
	reqAdminParam := strings.TrimSpace(r.URL.Query().Get("require_admin"))
	requireAdmin := reqAdminParam == "" || reqAdminParam == "1" || strings.EqualFold(reqAdminParam, "true")

	user, permissions, kind, err := s.resolveVerifyCredentials(r.Context(), r, appID, requireAdmin)
	if err != nil {
		if err == auth.ErrUnauthorized {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions for application")
		return
	}

	app, err := s.store.GetAppByID(r.Context(), appID)
	if err != nil || app == nil {
		writeError(w, http.StatusForbidden, "forbidden", "unknown application")
		return
	}

	grant, err := s.store.GetUserAppGrant(r.Context(), user.ID, appID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to query user grant")
		return
	}
	access := auth.EvaluateAppAccess(user, app, grant)

	allowed := access.AllowLogin
	if requireAdmin {
		allowed = access.AllowAdmin
	}
	if !allowed {
		s.recordAudit(r.Context(), r, user, "auth.verify_denied", appID, &user.ID, map[string]any{
			"require_admin": requireAdmin,
			"original_uri":  r.Header.Get("X-Original-URI"),
		})
		writeError(w, http.StatusForbidden, "forbidden", "insufficient permissions for application")
		return
	}

	effectivePerms := access.Permissions
	if kind == "pat" || kind == "oauth" {
		effectivePerms = intersectScopes(access.Permissions, permissions)
	}

	claims := crypto.ForwardAuthClaims{
		Timestamp:   strconv.FormatInt(time.Now().UTC().Unix(), 10),
		AppID:       app.AppID,
		UserID:      user.ID.String(),
		Email:       strings.ToLower(strings.TrimSpace(user.Email)),
		Name:        crypto.SanitizeHeaderLine(user.Name),
		GlobalRole:  user.GlobalRole,
		AppRole:     access.AppRole,
		Permissions: strings.Join(effectivePerms, ","),
	}
	sig := crypto.SignForwardAuth(s.cfg.HeaderHMACSecret, claims)

	w.Header().Set("X-Citadel-User-ID", claims.UserID)
	w.Header().Set("X-Citadel-Email", claims.Email)
	w.Header().Set("X-Citadel-Name", claims.Name)
	w.Header().Set("X-Citadel-Global-Role", claims.GlobalRole)
	w.Header().Set("X-Citadel-App-ID", claims.AppID)
	w.Header().Set("X-Citadel-App-Role", claims.AppRole)
	w.Header().Set("X-Citadel-Permissions", claims.Permissions)
	w.Header().Set("X-Citadel-Timestamp", claims.Timestamp)
	w.Header().Set("X-Citadel-Signature", sig)

	if user.GlobalRole == store.GlobalRoleSuperAdmin && grant == nil {
		s.maybeRecordVerifyAudit(r.Context(), r, user, app.AppID)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) maybeRecordVerifyAudit(ctx context.Context, r *http.Request, user *store.User, appID string) {
	origURI := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Original-URI")))
	for _, ext := range []string{".js", ".css", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".woff", ".woff2", ".ico"} {
		if strings.HasSuffix(origURI, ext) {
			return
		}
	}
	key := user.ID.String() + "|" + appID
	now := time.Now().UTC()
	verifyAuditMu.Lock()
	if len(verifyAuditSeen) > 512 {
		for k, t := range verifyAuditSeen {
			if now.Sub(t) > 15*time.Minute {
				delete(verifyAuditSeen, k)
			}
		}
	}
	last, ok := verifyAuditSeen[key]
	if ok && now.Sub(last) < 15*time.Minute {
		verifyAuditMu.Unlock()
		return
	}
	verifyAuditSeen[key] = now
	verifyAuditMu.Unlock()

	s.recordAudit(ctx, r, user, "auth.forward_verify", appID, &user.ID, map[string]any{
		"via":          "super_admin_auto",
		"original_uri": origURI,
	})
}

func (s *Server) resolveVerifyCredentials(ctx context.Context, r *http.Request, appID string, requireAdmin bool) (*store.User, []string, string, error) {
	// Priority 1: citadel_sid Cookie
	if p, err := s.auth.AuthenticateSession(ctx, r); err == nil && p != nil && p.User != nil {
		return p.User, nil, "session", nil
	}

	// Priority 2: Authorization: Bearer cit_pat_* / cit_at_*
	bearer := extractBearerToken(r.Header.Get("Authorization"))
	if bearer == "" {
		return nil, nil, "", auth.ErrUnauthorized
	}
	now := time.Now().UTC()
	if strings.HasPrefix(bearer, "cit_pat_") {
		pat, err := s.store.GetPATByHash(ctx, crypto.HashToken(bearer))
		if err != nil || pat == nil || pat.RevokedAt != nil || (pat.ExpiresAt != nil && now.After(*pat.ExpiresAt)) {
			return nil, nil, "", auth.ErrUnauthorized
		}
		u, err := s.store.GetUserByID(ctx, pat.UserID)
		if err != nil || u == nil || u.Disabled {
			return nil, nil, "", auth.ErrUnauthorized
		}
		if !patAllowsApp(pat.AllowedApps, appID) {
			return nil, nil, "", auth.ErrForbidden
		}
		if pat.LastUsedAt == nil || now.Sub(*pat.LastUsedAt) > 5*time.Minute {
			_ = s.store.TouchPAT(ctx, pat.ID, now)
		}
		return u, pat.Scopes, "pat", nil
	}
	if strings.HasPrefix(bearer, "cit_at_") {
		tok, err := s.store.GetOAuthTokenByAccessHash(ctx, crypto.HashToken(bearer))
		if err != nil || tok == nil || tok.RevokedAt != nil || now.After(tok.ExpiresAt) {
			return nil, nil, "", auth.ErrUnauthorized
		}
		u, err := s.store.GetUserByID(ctx, tok.UserID)
		if err != nil || u == nil || u.Disabled {
			return nil, nil, "", auth.ErrUnauthorized
		}
		if tok.AppID != appID {
			return nil, nil, "", auth.ErrForbidden
		}
		if requireAdmin {
			// OAuth tokens are primarily foreground tokens unless explicitly granted admin scopes;
			// still check user grant downstream, so pass token scopes through.
		}
		return u, tok.Scopes, "oauth", nil
	}
	return nil, nil, "", auth.ErrUnauthorized
}

type introspectRequest struct {
	Token string `json:"token"`
	AppID string `json:"app_id"`
}

func (s *Server) handleInternalAuthIntrospect(w http.ResponseWriter, r *http.Request) {
	var req introspectRequest
	if err := decodeJSONPermissive(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON payload")
		return
	}
	token := strings.TrimSpace(req.Token)
	appID := strings.TrimSpace(req.AppID)
	if token == "" || appID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	app, err := s.store.GetAppByID(r.Context(), appID)
	if err != nil || app == nil {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	now := time.Now().UTC()
	var (
		user        *store.User
		tokenKind   string
		tokenScopes []string
		expiresAt   *time.Time
	)

	switch {
	case strings.HasPrefix(token, "cit_pat_"):
		pat, err := s.store.GetPATByHash(r.Context(), crypto.HashToken(token))
		if err != nil || pat == nil || pat.RevokedAt != nil || (pat.ExpiresAt != nil && now.After(*pat.ExpiresAt)) {
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		if !patAllowsApp(pat.AllowedApps, appID) {
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		user, err = s.store.GetUserByID(r.Context(), pat.UserID)
		if err != nil || user == nil || user.Disabled {
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		if pat.LastUsedAt == nil || now.Sub(*pat.LastUsedAt) > 5*time.Minute {
			_ = s.store.TouchPAT(r.Context(), pat.ID, now)
		}
		tokenKind = "pat"
		tokenScopes = pat.Scopes
		expiresAt = pat.ExpiresAt

	case strings.HasPrefix(token, "cit_at_"):
		tok, err := s.store.GetOAuthTokenByAccessHash(r.Context(), crypto.HashToken(token))
		if err != nil || tok == nil || tok.RevokedAt != nil || now.After(tok.ExpiresAt) || tok.AppID != appID {
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		user, err = s.store.GetUserByID(r.Context(), tok.UserID)
		if err != nil || user == nil || user.Disabled {
			writeJSON(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		tokenKind = "oauth"
		tokenScopes = tok.Scopes
		t := tok.ExpiresAt
		expiresAt = &t

	default:
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	grant, err := s.store.GetUserAppGrant(r.Context(), user.ID, appID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to evaluate app grant")
		return
	}
	access := auth.EvaluateAppAccess(user, app, grant)
	if !access.AllowLogin && !access.AllowAdmin {
		writeJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}

	effectiveScopes := intersectScopes(access.Permissions, tokenScopes)
	resp := map[string]any{
		"active":     true,
		"token_kind": tokenKind,
		"user": map[string]any{
			"id":          user.ID.String(),
			"email":       user.Email,
			"name":        user.Name,
			"avatar_url":  user.AvatarURL,
			"global_role": user.GlobalRole,
		},
		"app_id":      app.AppID,
		"allow_login": access.AllowLogin,
		"allow_admin": access.AllowAdmin,
		"app_role":    access.AppRole,
		"scopes":      effectiveScopes,
	}
	if expiresAt != nil {
		resp["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

func patAllowsApp(allowedApps []string, appID string) bool {
	for _, a := range allowedApps {
		if a == "*" || a == appID {
			return true
		}
	}
	return false
}

func intersectScopes(rolePerms, tokenScopes []string) []string {
	if len(tokenScopes) == 0 {
		return rolePerms
	}
	hasWildcardAdmin := false
	roleSet := make(map[string]struct{}, len(rolePerms))
	for _, p := range rolePerms {
		if p == "admin:*" {
			hasWildcardAdmin = true
		}
		roleSet[p] = struct{}{}
	}
	out := make([]string, 0, len(tokenScopes))
	for _, s := range tokenScopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if hasWildcardAdmin {
			out = append(out, s)
			continue
		}
		if _, ok := roleSet[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

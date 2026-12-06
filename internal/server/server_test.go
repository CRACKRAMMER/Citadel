package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/config"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/mailer"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/CRACKRAMMER/Citadel/internal/turnstile"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

func seedTestApps(t *testing.T, st *store.MemoryStore) {
	t.Helper()
	ctx := context.Background()
	fixtures := []store.App{
		{
			AppID:                  "inkbranch",
			Name:                   "Blog",
			Description:            "Personal Publishing Platform",
			IconURL:                "https://blog.example.com/favicon.svg",
			PublicURL:              "https://blog.example.com",
			AdminPath:              "/blog/",
			UpstreamURL:            "http://127.0.0.1:3000",
			HealthURL:              "http://127.0.0.1:3000/api/health",
			LoginPolicy:            store.LoginPolicyOpen,
			RegistrationPolicy:     store.RegistrationPolicyDisabled,
			LegacyTokenPassthrough: true,
			OAuthClientID:          "cit_app_inkbranch",
			OAuthRedirectURIs:      []string{"https://blog.example.com/api/v1/public/auth/callback"},
			DefinedRoles: []store.AppRoleDefinition{
				{Role: "viewer", Label: "Viewer", Permissions: []string{"content:read"}},
				{Role: "editor", Label: "Editor", Permissions: []string{"content:read", "content:write", "media:write", "comments:moderate"}},
				{Role: "admin", Label: "Admin", Permissions: []string{"admin:*", "content:read", "content:write", "media:write", "comments:moderate", "webhooks:manage"}},
			},
		},
		{
			AppID:              "inkplay",
			Name:               "Arcade",
			Description:        "Web Game Platform",
			IconURL:            "https://play.example.com/favicon.svg",
			PublicURL:          "https://play.example.com",
			APIOrigin:          "https://play-api.example.com",
			AdminPath:          "/play/",
			UpstreamURL:        "http://127.0.0.1:8081",
			HealthURL:          "http://127.0.0.1:8081/healthz",
			LoginPolicy:        store.LoginPolicyOpen,
			RegistrationPolicy: store.RegistrationPolicyOpen,
			OAuthClientID:      "cit_app_inkplay",
			OAuthRedirectURIs:  []string{"https://play.example.com/auth/callback", "https://play-api.example.com/api/v1/auth/callback"},
			DefinedRoles: []store.AppRoleDefinition{
				{Role: "viewer", Label: "Viewer", Permissions: []string{"games:read", "analytics:read"}},
				{Role: "operator", Label: "Operator", Permissions: []string{"games:read", "games:write", "packages:upload"}},
				{Role: "admin", Label: "Admin", Permissions: []string{"admin:*", "games:read", "games:write", "settings:write"}},
			},
		},
	}
	for _, a := range fixtures {
		if _, err := st.RegisterApp(ctx, a, true); err != nil {
			t.Fatal(err)
		}
	}
}

func newTestServer(t *testing.T) (*Server, *store.MemoryStore, *config.Config) {
	t.Helper()
	masterKey, err := crypto.DeriveMasterKey("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		MasterKey:        masterKey,
		HasMasterKey:     true,
		SessionSecret:    masterKey[:],
		InternalSecret:   "internal-secret-test-value-64chars-000000000000000000000000000",
		HeaderHMACSecret: "hmac-secret-test-value-64chars-1111111111111111111111111111111",
		PublicURL:        "https://admin.example.com",
		InternalURL:      "http://127.0.0.1:8082",
		ListenAddr:       "127.0.0.1:8082",
		WebAuthnRPID:     "example.com",
		WebAuthnOrigins:  []string{"https://admin.example.com"},
		DevMode:          true,
	}
	st := store.NewMemoryStore()
	seedTestApps(t, st)
	authSvc := auth.NewService(cfg, st)
	srv := New(cfg, st, authSvc, nil)
	return srv, st, cfg
}

func seedUser(t *testing.T, st *store.MemoryStore, email, password, globalRole string) store.User {
	t.Helper()
	hash, err := crypto.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(context.Background(), store.User{
		ID:           uuid.New(),
		Email:        email,
		Name:         strings.Split(email, "@")[0],
		PasswordHash: hash,
		GlobalRole:   globalRole,
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func findSessionCookie(cookies []*http.Cookie) *http.Cookie {
	for _, c := range cookies {
		if (c.Name == auth.SecureSessionCookieName || c.Name == auth.SessionCookieName) && c.Value != "" {
			return c
		}
	}
	return nil
}

func loginCookieAndCSRF(t *testing.T, srv *Server, email, password string) (*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"email":    email,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:4567"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.Authenticated {
		t.Fatalf("unexpected login response: %s", rec.Body.String())
	}
	if c := findSessionCookie(rec.Result().Cookies()); c != nil {
		return c, resp.CSRFToken
	}
	t.Fatal("missing session cookie")
	return nil, ""
}

func TestHealthzAndForbiddenStatus(t *testing.T) {
	srv, _, _ := newTestServer(t)

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 /healthz, got %d", rec.Code)
	}
	var hz map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &hz)
	if hz["registered_apps"].(float64) < 2 {
		t.Fatalf("expected >= 2 seeded apps, got %v", hz)
	}

	recForb := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recForb, httptest.NewRequest(http.MethodGet, "/forbidden", nil))
	if recForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on /forbidden, got %d", recForb.Code)
	}
}

func TestAppRegisterPreservesUILoginPolicy(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	super := seedUser(t, st, "super@example.com", "SuperPass!123", store.GlobalRoleSuperAdmin)
	sid, csrf := loginCookieAndCSRF(t, srv, super.Email, "SuperPass!123")

	// Unauthorized internal call fails
	recUnauth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUnauth, httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{}`)))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without internal secret, got %d", recUnauth.Code)
	}

	// Register new app with policy=open
	payload := `{
		"app_id":"lumaplayer",
		"name":"LumaPlayer",
		"admin_path":"/luma/",
		"upstream_url":"http://127.0.0.1:8091",
		"login_policy":"open",
		"oauth_redirect_uris":["https://luma.example.com/cb"],
		"defined_roles":[{"role":"viewer","label":"Viewer","permissions":["media:read"]}]
	}`
	req := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
	}

	// Admin switches policy in UI to grant_required
	reqPol := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/apps/lumaplayer/policy", strings.NewReader(`{"login_policy":"grant_required"}`))
	reqPol.AddCookie(sid)
	reqPol.Header.Set("X-CSRF-Token", csrf)
	reqPol.Header.Set("Origin", "https://admin.example.com")
	recPol := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPol, reqPol)
	if recPol.Code != http.StatusOK {
		t.Fatalf("policy patch failed: %d %s", recPol.Code, recPol.Body.String())
	}

	// App restarts and re-registers with default "open": Citadel MUST preserve UI's "grant_required"
	reqRe := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(payload))
	reqRe.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recRe := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRe, reqRe)
	if recRe.Code != http.StatusOK {
		t.Fatalf("re-register failed: %d", recRe.Code)
	}
	var regResp map[string]any
	_ = json.Unmarshal(recRe.Body.Bytes(), &regResp)
	if regResp["login_policy"] != store.LoginPolicyGrantRequired {
		t.Fatalf("expected preserved login_policy=grant_required, got %v", regResp["login_policy"])
	}
}

func TestForwardAuthVerifyAndIntrospect(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	super := seedUser(t, st, "super@example.com", "SuperPass!123", store.GlobalRoleSuperAdmin)
	editor := seedUser(t, st, "editor@example.com", "EditorPass!123", store.GlobalRoleUser)

	// 1. Request without X-Citadel-Internal-Secret must be rejected (401) even from loopback
	reqExt := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqExt.RemoteAddr = "127.0.0.1:9000"
	reqExt.Header.Set("X-Forwarded-For", "1.2.3.4")
	recExt := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recExt, reqExt)
	if recExt.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without internal secret, got %d", recExt.Code)
	}

	// 2. Unauthenticated local request with valid internal secret -> 401
	reqAnon := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqAnon.RemoteAddr = "127.0.0.1:9000"
	reqAnon.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	recAnon := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAnon, reqAnon)
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated verify, got %d", recAnon.Code)
	}

	// 3. SuperAdmin -> 200 with valid ForwardAuth v2 HMAC signature (binding Name and AllowAdmin)
	superCookie, _ := loginCookieAndCSRF(t, srv, super.Email, "SuperPass!123")
	reqSuper := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkplay&require_admin=1", nil)
	reqSuper.RemoteAddr = "127.0.0.1:9000"
	reqSuper.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	reqSuper.AddCookie(superCookie)
	recSuper := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSuper, reqSuper)
	if recSuper.Code != http.StatusOK {
		t.Fatalf("expected 200 for super_admin verify, got %d %s", recSuper.Code, recSuper.Body.String())
	}
	claims := crypto.ForwardAuthClaims{
		Timestamp:   recSuper.Header().Get("X-Citadel-Timestamp"),
		AppID:       recSuper.Header().Get("X-Citadel-App-ID"),
		UserID:      recSuper.Header().Get("X-Citadel-User-ID"),
		Email:       recSuper.Header().Get("X-Citadel-Email"),
		Name:        recSuper.Header().Get("X-Citadel-Name"),
		GlobalRole:  recSuper.Header().Get("X-Citadel-Global-Role"),
		AppRole:     recSuper.Header().Get("X-Citadel-App-Role"),
		AllowAdmin:  recSuper.Header().Get("X-Citadel-Allow-Admin") == "true",
		Permissions: recSuper.Header().Get("X-Citadel-Permissions"),
	}
	if !claims.AllowAdmin {
		t.Fatalf("expected X-Citadel-Allow-Admin=true, got %q", recSuper.Header().Get("X-Citadel-Allow-Admin"))
	}
	if err := crypto.VerifyForwardAuth(cfg.HeaderHMACSecret, claims, recSuper.Header().Get("X-Citadel-Signature"), time.Now().UTC(), 60*time.Second); err != nil {
		t.Fatalf("signature emitted by /verify failed verification: %v", err)
	}
	if !strings.Contains(claims.Permissions, "admin:*") {
		t.Fatalf("expected admin:* in super_admin permissions, got %q", claims.Permissions)
	}

	// 4. Ungranted regular user -> 403
	editorCookie, editorCSRF := loginCookieAndCSRF(t, srv, editor.Email, "EditorPass!123")
	reqEdDenied := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqEdDenied.RemoteAddr = "127.0.0.1:9000"
	reqEdDenied.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	reqEdDenied.AddCookie(editorCookie)
	recEdDenied := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEdDenied, reqEdDenied)
	if recEdDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for ungranted user, got %d", recEdDenied.Code)
	}

	// 5. Grant editor allow_admin on inkbranch -> 200 with editor permissions
	_, _ = st.UpsertUserAppGrant(context.Background(), store.UserAppGrant{
		UserID:     editor.ID,
		AppID:      "inkbranch",
		AllowLogin: true,
		AllowAdmin: true,
		AppRole:    "editor",
	})
	reqEdOK := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqEdOK.RemoteAddr = "127.0.0.1:9000"
	reqEdOK.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	reqEdOK.AddCookie(editorCookie)
	recEdOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEdOK, reqEdOK)
	if recEdOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for granted editor, got %d", recEdOK.Code)
	}
	if recEdOK.Header().Get("X-Citadel-App-Role") != "editor" || !strings.Contains(recEdOK.Header().Get("X-Citadel-Permissions"), "content:write") {
		t.Fatalf("unexpected editor headers: role=%s perms=%s", recEdOK.Header().Get("X-Citadel-App-Role"), recEdOK.Header().Get("X-Citadel-Permissions"))
	}

	// 6. Create PAT scoped only to inkbranch + content:read (with password step-up) and introspect
	patBody := `{"name":"CI Script","allowed_apps":["inkbranch"],"scopes":["content:read"],"password":"EditorPass!123"}`
	reqPAT := httptest.NewRequest(http.MethodPost, "/api/v1/security/pats", strings.NewReader(patBody))
	reqPAT.AddCookie(editorCookie)
	reqPAT.Header.Set("X-CSRF-Token", editorCSRF)
	reqPAT.Header.Set("Origin", "https://admin.example.com")
	recPAT := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPAT, reqPAT)
	if recPAT.Code != http.StatusCreated {
		t.Fatalf("create PAT failed: %d %s", recPAT.Code, recPAT.Body.String())
	}
	var patResp struct {
		PlainToken string                    `json:"plain_token"`
		PAT        store.PersonalAccessToken `json:"pat"`
	}
	_ = json.Unmarshal(recPAT.Body.Bytes(), &patResp)
	if !strings.HasPrefix(patResp.PlainToken, "cit_pat_") {
		t.Fatalf("expected cit_pat_ prefix, got %q", patResp.PlainToken)
	}

	// Introspect for inkbranch -> active: true
	reqIntro := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/introspect", strings.NewReader(`{"token":"`+patResp.PlainToken+`","app_id":"inkbranch"}`))
	reqIntro.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recIntro := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recIntro, reqIntro)
	var introOK map[string]any
	_ = json.Unmarshal(recIntro.Body.Bytes(), &introOK)
	if introOK["active"] != true || introOK["app_role"] != "editor" {
		t.Fatalf("expected active PAT introspect for inkbranch, got %v", introOK)
	}

	// Introspect for disallowed app inkplay -> active: false
	reqIntroOther := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/introspect", strings.NewReader(`{"token":"`+patResp.PlainToken+`","app_id":"inkplay"}`))
	reqIntroOther.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recIntroOther := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recIntroOther, reqIntroOther)
	var introFalse map[string]any
	_ = json.Unmarshal(recIntroOther.Body.Bytes(), &introFalse)
	if introFalse["active"] != false {
		t.Fatalf("expected active=false for unallowed app inkplay, got %v", introFalse)
	}

	// Verify PAT via ForwardAuth Bearer header also passes for inkbranch
	reqVerifyPAT := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqVerifyPAT.RemoteAddr = "127.0.0.1:9000"
	reqVerifyPAT.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	reqVerifyPAT.Header.Set("Authorization", "Bearer "+patResp.PlainToken)
	recVerifyPAT := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recVerifyPAT, reqVerifyPAT)
	if recVerifyPAT.Code != http.StatusOK || recVerifyPAT.Header().Get("X-Citadel-Permissions") != "content:read" {
		t.Fatalf("expected PAT verify 200 with narrowed scope content:read, got %d perms=%q", recVerifyPAT.Code, recVerifyPAT.Header().Get("X-Citadel-Permissions"))
	}
}

func TestOAuth2PKCEThreePoliciesAndReplayProtection(t *testing.T) {
	srv, st, _ := newTestServer(t)
	player := seedUser(t, st, "player@example.com", "PlayerPass!123", store.GlobalRoleUser)
	playerCookie, _ := loginCookieAndCSRF(t, srv, player.Email, "PlayerPass!123")

	verifier := "pkce_verifier_with_more_than_43_characters_1234567890"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authURL := "/oauth/authorize?response_type=code&client_id=cit_app_inkplay&redirect_uri=" +
		url.QueryEscape("https://play.example.com/auth/callback") +
		"&scope=profile+email&state=xyz123&code_challenge=" + challenge + "&code_challenge_method=S256"

	// 1. Default policy is "open": user without explicit grant gets 302 with code
	reqAuth := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuth.AddCookie(playerCookie)
	recAuth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusFound {
		t.Fatalf("expected 302 under open policy, got %d body=%s", recAuth.Code, recAuth.Body.String())
	}
	loc, err := url.Parse(recAuth.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	code := loc.Query().Get("code")
	if !strings.HasPrefix(code, "cit_code_") || loc.Query().Get("state") != "xyz123" {
		t.Fatalf("unexpected callback URL: %s", loc.String())
	}

	// Wrong verifier must fail
	badTokBody, _ := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     "cit_app_inkplay",
		"code":          code,
		"redirect_uri":  "https://play.example.com/auth/callback",
		"code_verifier": "wrong_verifier_with_more_than_43_characters_000000000000",
	})
	reqBadTok := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewReader(badTokBody))
	reqBadTok.Header.Set("Origin", "https://play.example.com")
	recBadTok := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadTok, reqBadTok)
	if recBadTok.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong PKCE verifier, got %d", recBadTok.Code)
	}
	if recBadTok.Header().Get("Access-Control-Allow-Origin") != "https://play.example.com" {
		t.Fatalf("expected CORS header for play.example.com, got %q", recBadTok.Header().Get("Access-Control-Allow-Origin"))
	}

	// Note: because ConsumeOAuthCode marks code used before checking PKCE verifier (single-use code!),
	// authorize again for valid exchange & replay check
	reqAuth2 := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuth2.AddCookie(playerCookie)
	recAuth2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth2, reqAuth2)
	loc2, _ := url.Parse(recAuth2.Header().Get("Location"))
	code2 := loc2.Query().Get("code")

	goodTokBody, _ := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     "cit_app_inkplay",
		"code":          code2,
		"redirect_uri":  "https://play.example.com/auth/callback",
		"code_verifier": verifier,
	})
	reqTok := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewReader(goodTokBody))
	reqTok.Header.Set("Origin", "https://play.example.com")
	recTok := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recTok, reqTok)
	if recTok.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid PKCE exchange, got %d %s", recTok.Code, recTok.Body.String())
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(recTok.Body.Bytes(), &tokResp)
	if !strings.HasPrefix(tokResp.AccessToken, "cit_at_") {
		t.Fatalf("expected cit_at_ token, got %q", tokResp.AccessToken)
	}

	// Replay same code2 must fail!
	reqReplay := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewReader(goodTokBody))
	recReplay := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on authorization code replay, got %d", recReplay.Code)
	}

	// Userinfo check
	reqInfo := httptest.NewRequest(http.MethodGet, "/api/v1/oauth/userinfo", nil)
	reqInfo.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	reqInfo.Header.Set("Origin", "https://play.example.com")
	recInfo := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recInfo, reqInfo)
	if recInfo.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/oauth/userinfo, got %d %s", recInfo.Code, recInfo.Body.String())
	}

	// 2. Policy = grant_required: ungranted player gets 403, granted player gets 302
	_, _ = st.UpdateAppLoginPolicy(context.Background(), "inkplay", store.LoginPolicyGrantRequired)
	reqAuth3 := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuth3.AddCookie(playerCookie)
	recAuth3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth3, reqAuth3)
	if recAuth3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 under grant_required without grant, got %d", recAuth3.Code)
	}

	_, _ = st.UpsertUserAppGrant(context.Background(), store.UserAppGrant{
		UserID:     player.ID,
		AppID:      "inkplay",
		AllowLogin: true,
		AllowAdmin: false,
		AppRole:    "viewer",
	})
	reqAuth4 := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuth4.AddCookie(playerCookie)
	recAuth4 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth4, reqAuth4)
	if recAuth4.Code != http.StatusFound {
		t.Fatalf("expected 302 under grant_required with allow_login=true, got %d", recAuth4.Code)
	}

	// 3. Policy = disabled: denied with 403
	_, _ = st.UpdateAppLoginPolicy(context.Background(), "inkplay", store.LoginPolicyDisabled)
	reqAuth5 := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuth5.AddCookie(playerCookie)
	recAuth5 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth5, reqAuth5)
	if recAuth5.Code != http.StatusForbidden {
		t.Fatalf("expected 403 under disabled policy, got %d", recAuth5.Code)
	}
}

func TestMFALoginRecoveryBurnCSRFAndOpenRedirect(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	u := seedUser(t, st, "mfa@example.com", "MfaPass!123", store.GlobalRoleAdmin)

	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Citadel", AccountName: u.Email})
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := crypto.EncryptBytes(cfg.MasterKey[:], []byte(key.Secret()))
	codes, hashes, _ := crypto.GenerateRecoveryCodes(2)
	now := time.Now().UTC()
	_ = st.UpsertTOTP(context.Background(), store.TOTPRecord{
		UserID:             u.ID,
		EncryptedSecret:    enc,
		RecoveryCodeHashes: hashes,
		Enabled:            true,
		VerifiedAt:         &now,
	})

	// Step 1 login returns mfa_required
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"mfa@example.com","password":"MfaPass!123"}`))
	reqLogin.Header.Set("Content-Type", "application/json")
	recLogin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLogin, reqLogin)
	var lResp struct {
		MFARequired bool   `json:"mfa_required"`
		MFAToken    string `json:"mfa_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &lResp)
	if !lResp.MFARequired || lResp.MFAToken == "" {
		t.Fatalf("expected MFA challenge, got %s", recLogin.Body.String())
	}

	// Verify using one-time recovery code (without hyphens & lowercase to verify normalization)
	normCode := strings.ToLower(strings.ReplaceAll(codes[0], "-", ""))
	mfaBody, _ := json.Marshal(map[string]string{
		"mfa_token": lResp.MFAToken,
		"code":      normCode,
		"rd":        "//evil.example.com/steal",
	})
	reqMFA := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", bytes.NewReader(mfaBody))
	reqMFA.Header.Set("Content-Type", "application/json")
	recMFA := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recMFA, reqMFA)
	if recMFA.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid recovery code, got %d %s", recMFA.Code, recMFA.Body.String())
	}
	var mfaResp map[string]any
	_ = json.Unmarshal(recMFA.Body.Bytes(), &mfaResp)
	if mfaResp["redirect_to"] != "/" {
		t.Fatalf("expected Open Redirect //evil.example.com sanitized to /, got %v", mfaResp["redirect_to"])
	}

	// Ensure same recovery code cannot be reused
	reqLogin2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"mfa@example.com","password":"MfaPass!123"}`))
	reqLogin2.Header.Set("Content-Type", "application/json")
	recLogin2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLogin2, reqLogin2)
	var lResp2 struct {
		MFAToken string `json:"mfa_token"`
	}
	_ = json.Unmarshal(recLogin2.Body.Bytes(), &lResp2)
	reuseBody, _ := json.Marshal(map[string]string{
		"mfa_token": lResp2.MFAToken,
		"code":      codes[0],
	})
	reqReuse := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", bytes.NewReader(reuseBody))
	reqReuse.Header.Set("Content-Type", "application/json")
	recReuse := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recReuse, reqReuse)
	if recReuse.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when reusing burned recovery code, got %d", recReuse.Code)
	}

	// Ensure CSRF failure on state-changing endpoint without X-CSRF-Token
	sid := findSessionCookie(recMFA.Result().Cookies())
	reqNoCSRF := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/apps/inkplay/policy", strings.NewReader(`{"login_policy":"disabled"}`))
	reqNoCSRF.AddCookie(sid)
	recNoCSRF := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF failure without X-CSRF-Token, got %d", recNoCSRF.Code)
	}

	// Direct SanitizeReturnURL checks
	for _, bad := range []string{"//evil.com", `/\evil.com`, "https://evil.com/x", "javascript:alert(1)"} {
		if got := srv.auth.SanitizeReturnURL(context.Background(), bad, false); got != "/" {
			t.Fatalf("SanitizeReturnURL(%q) = %q, want /", bad, got)
		}
	}
	for _, good := range []string{"/play/", "/blog/posts?page=2", "/oauth/authorize?client_id=cit_app_inkplay&state=abc"} {
		if got := srv.auth.SanitizeReturnURL(context.Background(), good, false); got != good {
			t.Fatalf("SanitizeReturnURL(%q) = %q, want %q", good, got, good)
		}
	}
}

var testOTPRegex = regexp.MustCompile(`\b(\d{6})\b`)

func extractTestOTP(t *testing.T, msg mailer.Message) string {
	t.Helper()
	m := testOTPRegex.FindStringSubmatch(msg.TextBody)
	if len(m) != 2 {
		t.Fatalf("failed to find 6-digit OTP in email body: %q", msg.TextBody)
	}
	return m[1]
}

func newRegTestServer(t *testing.T, cooldownSec int) (*Server, *store.MemoryStore, *config.Config, *mailer.MemoryMailer, *turnstile.MockVerifier) {
	t.Helper()
	masterKey, err := crypto.DeriveMasterKey("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		MasterKey:               masterKey,
		HasMasterKey:            true,
		SessionSecret:           masterKey[:],
		InternalSecret:          "internal-secret-test-value-64chars-000000000000000000000000000",
		HeaderHMACSecret:        "hmac-secret-test-value-64chars-1111111111111111111111111111111",
		PublicURL:               "https://admin.example.com",
		InternalURL:             "http://127.0.0.1:8082",
		ListenAddr:              "127.0.0.1:8082",
		WebAuthnRPID:            "example.com",
		WebAuthnOrigins:         []string{"https://admin.example.com"},
		DevMode:                 true,
		AllowRegistration:       true,
		MailProvider:            "memory",
		MailFrom:                "Citadel <noreply@notify.example.com>",
		MailBrandName:           "Citadel",
		EmailOTPTTLSeconds:      600,
		EmailOTPCooldownSeconds: cooldownSec,
	}
	st := store.NewMemoryStore()
	seedTestApps(t, st)
	mm := mailer.NewMemoryMailer()
	tv := &turnstile.MockVerifier{SiteKeyValue: "1x00000000000000000000AA"}
	authSvc := auth.NewService(cfg, st)
	srv := New(cfg, st, authSvc, nil, WithMailer(mm), WithTurnstile(tv))
	return srv, st, cfg, mm, tv
}

func TestOAuthAuthorizeSignupHintAndHostedRegistrationFlow(t *testing.T) {
	srv, st, _, mm, tv := newRegTestServer(t, 60)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_reg_flow_pkce"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	// 1. /oauth/authorize with screen_hint=signup redirects to /register?rd=... without screen_hint loop
	authURL := "/oauth/authorize?response_type=code&client_id=cit_app_inkplay" +
		"&redirect_uri=" + url.QueryEscape("https://play.example.com/auth/callback") +
		"&scope=" + url.QueryEscape("openid profile email") +
		"&state=reg_state_1&code_challenge=" + challenge + "&code_challenge_method=S256&screen_hint=signup"
	recAuth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth, httptest.NewRequest(http.MethodGet, authURL, nil))
	if recAuth.Code != http.StatusFound {
		t.Fatalf("expected 302 from /oauth/authorize, got %d", recAuth.Code)
	}
	loc := recAuth.Header().Get("Location")
	if !strings.HasPrefix(loc, "/register?rd=") {
		t.Fatalf("expected redirect to /register?rd=..., got %q", loc)
	}
	parsedLoc, _ := url.Parse(loc)
	rdAfterReg := parsedLoc.Query().Get("rd")
	if strings.Contains(rdAfterReg, "screen_hint") {
		t.Fatalf("expected screen_hint stripped from rd, got %q", rdAfterReg)
	}

	// 2. Context check: inkplay open, inkbranch disabled
	recCtxPlay := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCtxPlay, httptest.NewRequest(http.MethodGet, "/api/v1/auth/register/context?client_id=cit_app_inkplay", nil))
	var ctxPlay struct {
		Allowed bool `json:"allowed"`
		Turnstile struct {
			Enabled bool   `json:"enabled"`
			SiteKey string `json:"site_key"`
		} `json:"turnstile"`
	}
	_ = json.Unmarshal(recCtxPlay.Body.Bytes(), &ctxPlay)
	if !ctxPlay.Allowed || !ctxPlay.Turnstile.Enabled || ctxPlay.Turnstile.SiteKey == "" {
		t.Fatalf("expected inkplay open registration & turnstile enabled, got %s", recCtxPlay.Body.String())
	}

	recCtxBlog := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCtxBlog, httptest.NewRequest(http.MethodGet, "/api/v1/auth/register/context?client_id=cit_app_inkbranch", nil))
	var ctxBlog struct {
		Allowed bool `json:"allowed"`
	}
	_ = json.Unmarshal(recCtxBlog.Body.Bytes(), &ctxBlog)
	if ctxBlog.Allowed {
		t.Fatalf("expected inkbranch registration disabled by default, got %s", recCtxBlog.Body.String())
	}

	// 3. Missing turnstile rejected
	recNoTS := httptest.NewRecorder()
	reqNoTS := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/send-code",
		strings.NewReader(`{"email":"newplayer@example.com","client_id":"cit_app_inkplay"}`))
	reqNoTS.Header.Set("Content-Type", "application/json")
	reqNoTS.RemoteAddr = "203.0.113.10:1234"
	srv.Handler().ServeHTTP(recNoTS, reqNoTS)
	if recNoTS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when turnstile token omitted, got %d %s", recNoTS.Code, recNoTS.Body.String())
	}

	// 4. Send OTP for inkplay
	recSend := httptest.NewRecorder()
	reqSend := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/send-code",
		strings.NewReader(`{"email":"NewPlayer@Example.COM","client_id":"cit_app_inkplay","turnstile_token":"ok_tok"}`))
	reqSend.Header.Set("Content-Type", "application/json")
	reqSend.RemoteAddr = "203.0.113.10:1234"
	srv.Handler().ServeHTTP(recSend, reqSend)
	if recSend.Code != http.StatusOK {
		t.Fatalf("expected 200 send-code, got %d %s", recSend.Code, recSend.Body.String())
	}
	if len(tv.Calls) == 0 || tv.Calls[len(tv.Calls)-1].ExpectedAction != "register_send_code" {
		t.Fatalf("expected turnstile verification call with register_send_code action")
	}
	sent := mm.Sent()
	if len(sent) != 1 || sent[0].To != "newplayer@example.com" {
		t.Fatalf("expected 1 outbound OTP email, got %+v", sent)
	}
	otp := extractTestOTP(t, sent[0])

	// 5. Resend during cooldown -> 429
	recCooldown := httptest.NewRecorder()
	reqCooldown := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/send-code",
		strings.NewReader(`{"email":"newplayer@example.com","client_id":"cit_app_inkplay","turnstile_token":"ok_tok2"}`))
	reqCooldown.Header.Set("Content-Type", "application/json")
	reqCooldown.RemoteAddr = "203.0.113.10:1234"
	srv.Handler().ServeHTTP(recCooldown, reqCooldown)
	if recCooldown.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 cooldown on immediate resend, got %d %s", recCooldown.Code, recCooldown.Body.String())
	}

	// 6. Verify registration & follow rd back to /oauth/authorize
	verifyBody, _ := json.Marshal(map[string]string{
		"email":    "newplayer@example.com",
		"code":     otp,
		"name":     "New Arcade Player",
		"password": "PlayerSecret!2026",
		"rd":       rdAfterReg,
	})
	recVerify := httptest.NewRecorder()
	reqVerify := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/verify", bytes.NewReader(verifyBody))
	reqVerify.Header.Set("Content-Type", "application/json")
	reqVerify.RemoteAddr = "203.0.113.10:1234"
	srv.Handler().ServeHTTP(recVerify, reqVerify)
	if recVerify.Code != http.StatusCreated {
		t.Fatalf("expected 201 on verify, got %d %s", recVerify.Code, recVerify.Body.String())
	}
	var verifyResp struct {
		Authenticated bool   `json:"authenticated"`
		RedirectTo    string `json:"redirect_to"`
	}
	_ = json.Unmarshal(recVerify.Body.Bytes(), &verifyResp)
	if !verifyResp.Authenticated || !strings.HasPrefix(verifyResp.RedirectTo, "/oauth/authorize?") {
		t.Fatalf("expected authenticated session & /oauth/authorize redirect, got %s", recVerify.Body.String())
	}

	u, err := st.GetUserByEmail(context.Background(), "newplayer@example.com")
	if err != nil || u == nil || u.EmailVerifiedAt == nil || u.GlobalRole != store.GlobalRoleUser {
		t.Fatalf("expected verified user role, got %+v err=%v", u, err)
	}

	sid := findSessionCookie(recVerify.Result().Cookies())
	if sid == nil {
		t.Fatal("expected session cookie after registration")
	}

	// Follow sanitized redirect -> immediately issues authorization code for InkPlay
	reqAuthorizeFollow := httptest.NewRequest(http.MethodGet, verifyResp.RedirectTo, nil)
	reqAuthorizeFollow.AddCookie(sid)
	recAuthorizeFollow := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuthorizeFollow, reqAuthorizeFollow)
	if recAuthorizeFollow.Code != http.StatusFound || !strings.Contains(recAuthorizeFollow.Header().Get("Location"), "code=cit_code_") {
		t.Fatalf("expected OAuth callback with authorization code, got %d %q", recAuthorizeFollow.Code, recAuthorizeFollow.Header().Get("Location"))
	}
}

func TestEmailCodeAttemptLockoutAndInternalRegistration(t *testing.T) {
	srv, st, cfg, mm, _ := newRegTestServer(t, 0)

	// Brute force protection on email OTP
	sendReq := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/register/send-code",
		strings.NewReader(`{"app_id":"inkplay","email":"brute@example.com"}`))
	sendReq.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recSend := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSend, sendReq)
	if recSend.Code != http.StatusOK {
		t.Fatalf("internal send-code failed: %d %s", recSend.Code, recSend.Body.String())
	}
	realOTP := extractTestOTP(t, mm.Sent()[0])

	wrongOTP := "000000"
	if realOTP == wrongOTP {
		wrongOTP = "111111"
	}
	for i := 0; i < 5; i++ {
		badBody, _ := json.Marshal(map[string]any{
			"app_id":   "inkplay",
			"email":    "brute@example.com",
			"code":     wrongOTP,
			"name":     "Brute",
			"password": "Password!2026",
		})
		recBad := httptest.NewRecorder()
		reqBad := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/register/verify", bytes.NewReader(badBody))
		reqBad.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
		srv.Handler().ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d expected 400 invalid_code, got %d", i+1, recBad.Code)
		}
	}
	// Real OTP must now be burned!
	realBody, _ := json.Marshal(map[string]any{
		"app_id":   "inkplay",
		"email":    "brute@example.com",
		"code":     realOTP,
		"name":     "Brute",
		"password": "Password!2026",
	})
	recBurned := httptest.NewRecorder()
	reqBurned := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/register/verify", bytes.NewReader(realBody))
	reqBurned.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	srv.Handler().ServeHTTP(recBurned, reqBurned)
	if recBurned.Code != http.StatusBadRequest {
		t.Fatalf("expected locked OTP after 5 wrong guesses, got %d %s", recBurned.Code, recBurned.Body.String())
	}

	// Headless registration + OAuth token issuance
	recSend2 := httptest.NewRecorder()
	reqSend2 := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/register/send-code",
		strings.NewReader(`{"app_id":"inkplay","email":"headless@example.com"}`))
	reqSend2.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	srv.Handler().ServeHTTP(recSend2, reqSend2)
	if recSend2.Code != http.StatusOK {
		t.Fatalf("expected 200 send-code2, got %d", recSend2.Code)
	}
	otp2 := extractTestOTP(t, mm.Sent()[len(mm.Sent())-1])

	verify2, _ := json.Marshal(map[string]any{
		"app_id":            "inkplay",
		"email":             "headless@example.com",
		"code":              otp2,
		"name":              "Headless Player",
		"password":          "HeadlessPass!2026",
		"issue_oauth_token": true,
	})
	recH := httptest.NewRecorder()
	reqH := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/register/verify", bytes.NewReader(verify2))
	reqH.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	srv.Handler().ServeHTTP(recH, reqH)
	if recH.Code != http.StatusCreated {
		t.Fatalf("expected 201 headless verify, got %d %s", recH.Code, recH.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(recH.Body.Bytes(), &tokResp)
	if tokResp["registered"] != true || !strings.HasPrefix(tokResp["access_token"].(string), "cit_at_") {
		t.Fatalf("expected registered=true + access_token, got %s", recH.Body.String())
	}

	// Disabled app (inkbranch) rejects internal registration; admin toggle can enable it
	recDeny := httptest.NewRecorder()
	reqDeny := httptest.NewRequest(http.MethodPost, "/internal/v1/auth/register/send-code",
		strings.NewReader(`{"app_id":"inkbranch","email":"bloguser@example.com"}`))
	reqDeny.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	srv.Handler().ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for inkbranch registration disabled, got %d", recDeny.Code)
	}

	_ = seedUser(t, st, "policyadmin@example.com", "AdminSecret!123", store.GlobalRoleSuperAdmin)
	sid, csrf := loginCookieAndCSRF(t, srv, "policyadmin@example.com", "AdminSecret!123")
	recPatch := httptest.NewRecorder()
	reqPatch := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/apps/inkbranch/policy",
		strings.NewReader(`{"registration_policy":"open"}`))
	reqPatch.AddCookie(sid)
	reqPatch.Header.Set("X-CSRF-Token", csrf)
	srv.Handler().ServeHTTP(recPatch, reqPatch)
	if recPatch.Code != http.StatusOK {
		t.Fatalf("expected 200 toggling registration_policy, got %d %s", recPatch.Code, recPatch.Body.String())
	}
	appBlog, _ := st.GetAppByID(context.Background(), "inkbranch")
	if appBlog.RegistrationPolicy != store.RegistrationPolicyOpen {
		t.Fatalf("expected inkbranch registration_policy=open, got %q", appBlog.RegistrationPolicy)
	}
}

func TestPasswordResetRestrictionsAndSuccess(t *testing.T) {
	srv, st, _, mm, _ := newRegTestServer(t, 0)

	super := seedUser(t, st, "root@example.com", "RootSecret!123", store.GlobalRoleSuperAdmin)
	totpUser := seedUser(t, st, "totpuser@example.com", "TotpSecret!123", store.GlobalRoleUser)
	_ = seedUser(t, st, "plainuser@example.com", "OldUserPass!123", store.GlobalRoleUser)

	if err := st.UpsertTOTP(context.Background(), store.TOTPRecord{
		UserID:  totpUser.ID,
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	_ = super

	// 1. super_admin reset request returns uniform 200, sends ZERO emails
	for _, blockedEmail := range []string{"root@example.com", "totpuser@example.com", "nonexistent@example.com"} {
		beforeCount := len(mm.Sent())
		body, _ := json.Marshal(map[string]string{
			"email":           blockedEmail,
			"turnstile_token": "tok_123",
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password-reset/send-code", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.5:9000"
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected uniform 200 for %s, got %d %s", blockedEmail, rec.Code, rec.Body.String())
		}
		if len(mm.Sent()) != beforeCount {
			t.Fatalf("expected NO email sent to privileged/TOTP/unknown %s", blockedEmail)
		}
	}

	// 2. Plain user without TOTP succeeds and invalidates prior sessions
	oldCookie, _ := loginCookieAndCSRF(t, srv, "plainuser@example.com", "OldUserPass!123")

	recSend := httptest.NewRecorder()
	reqSend := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password-reset/send-code",
		strings.NewReader(`{"email":"plainuser@example.com","turnstile_token":"tok_ok"}`))
	reqSend.Header.Set("Content-Type", "application/json")
	reqSend.RemoteAddr = "198.51.100.5:9000"
	srv.Handler().ServeHTTP(recSend, reqSend)
	if recSend.Code != http.StatusOK || len(mm.Sent()) != 1 {
		t.Fatalf("expected password reset email sent to plainuser, code=%d sent=%d", recSend.Code, len(mm.Sent()))
	}
	otp := extractTestOTP(t, mm.Sent()[0])

	confBody, _ := json.Marshal(map[string]string{
		"email":        "plainuser@example.com",
		"code":         otp,
		"new_password": "BrandNewPassword!2026",
	})
	recConf := httptest.NewRecorder()
	reqConf := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password-reset/confirm", bytes.NewReader(confBody))
	reqConf.Header.Set("Content-Type", "application/json")
	reqConf.RemoteAddr = "198.51.100.5:9000"
	srv.Handler().ServeHTTP(recConf, reqConf)
	if recConf.Code != http.StatusOK {
		t.Fatalf("expected 200 password reset confirm, got %d %s", recConf.Code, recConf.Body.String())
	}

	// Old session invalidated
	recMeOld := httptest.NewRecorder()
	reqMeOld := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	reqMeOld.AddCookie(oldCookie)
	srv.Handler().ServeHTTP(recMeOld, reqMeOld)
	var meResp struct {
		Authenticated bool `json:"authenticated"`
	}
	_ = json.Unmarshal(recMeOld.Body.Bytes(), &meResp)
	if meResp.Authenticated {
		t.Fatal("expected old session invalidated after password reset")
	}

	// New password logs in cleanly
	_, _ = loginCookieAndCSRF(t, srv, "plainuser@example.com", "BrandNewPassword!2026")
}

func TestPublicBrandingAndHTMLInjection(t *testing.T) {
	mockDist := fstest.MapFS{
		"dist/index.html": {
			Data: []byte(`<!doctype html><html><head><title>Citadel · 统一身份与权限中心</title></head><body><div id="root"></div></body></html>`),
		},
	}

	// 1. Default Citadel branding
	masterKey, err := crypto.DeriveMasterKey("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	if err != nil {
		t.Fatal(err)
	}
	defCfg := &config.Config{
		MasterKey:       masterKey,
		SessionSecret:   []byte("session-secret-key-for-unit-tests"),
		PublicURL:       "https://auth.example.com",
		WebAuthnRPID:    "example.com",
		WebAuthnOrigins: []string{"https://auth.example.com"},
	}
	stDef := store.NewMemoryStore()
	srvDef := New(defCfg, stDef, auth.NewService(defCfg, stDef), mockDist)

	recDefAPI := httptest.NewRecorder()
	srvDef.Handler().ServeHTTP(recDefAPI, httptest.NewRequest(http.MethodGet, "/api/v1/public/branding", nil))
	if recDefAPI.Code != http.StatusOK {
		t.Fatalf("expected 200 on default branding, got %d", recDefAPI.Code)
	}
	var defBrand config.Branding
	if err := json.Unmarshal(recDefAPI.Body.Bytes(), &defBrand); err != nil {
		t.Fatal(err)
	}
	if defBrand.Name != "Citadel" || defBrand.Mark != "" || defBrand.Subtitle != "Single Sign-On Gate" || defBrand.PublicHost != "auth.example.com" || defBrand.DefaultBackground != "minimal" || defBrand.BackgroundImageURL != "" {
		t.Fatalf("unexpected default branding: %+v", defBrand)
	}

	// 2. Custom white-label branding + unsafe logo URL filtering + CORS + TOTP issuer + OAuth error HTML + duplicate email
	customCfg := &config.Config{
		MasterKey:               masterKey,
		SessionSecret:           []byte("session-secret-key-for-unit-tests"),
		PublicURL:               "https://admin.example.com",
		WebAuthnRPID:            "example.com",
		WebAuthnOrigins:         []string{"https://admin.example.com"},
		BrandName:               "ACME",
		BrandMark:               "ACME",
		BrandLogoURL:            "javascript:alert(1)",
		DefaultBackground:       "orbital",
		BackgroundImageURL:      "javascript:alert(2)",
		BrandSubtitle:           "example.com · Single Sign-On Gate",
		AllowRegistration:       true,
		EmailOTPTTLSeconds:      600,
		EmailOTPCooldownSeconds: 60,
	}
	stCustom := store.NewMemoryStore()
	seedTestApps(t, stCustom)
	mm := mailer.NewMemoryMailer()
	authCustom := auth.NewService(customCfg, stCustom)
	srvCustom := New(customCfg, stCustom, authCustom, mockDist, WithMailer(mm), WithTurnstile(&turnstile.DisabledVerifier{}))

	reqCustomAPI := httptest.NewRequest(http.MethodGet, "/api/v1/public/branding", nil)
	reqCustomAPI.Header.Set("Origin", "https://play.example.com")
	recCustomAPI := httptest.NewRecorder()
	srvCustom.Handler().ServeHTTP(recCustomAPI, reqCustomAPI)
	if recCustomAPI.Code != http.StatusOK {
		t.Fatalf("expected 200 on custom branding, got %d", recCustomAPI.Code)
	}
	if gotCORS := recCustomAPI.Header().Get("Access-Control-Allow-Origin"); gotCORS != "https://play.example.com" {
		t.Fatalf("expected CORS for play.example.com, got %q", gotCORS)
	}
	var customBrand config.Branding
	if err := json.Unmarshal(recCustomAPI.Body.Bytes(), &customBrand); err != nil {
		t.Fatal(err)
	}
	if customBrand.Name != "ACME" || customBrand.Mark != "ACME" || customBrand.LogoURL != "" || customBrand.IconURL != "https://admin.example.com/brand/icon.svg" || customBrand.FaviconURL != "https://admin.example.com/favicon.svg" || customBrand.PublicHost != "admin.example.com" || customBrand.WebAuthnRPID != "example.com" || customBrand.DefaultBackground != "orbital" || customBrand.BackgroundImageURL != "" {
		t.Fatalf("unexpected custom branding: %+v", customBrand)
	}

	// Custom background image URL defaults preset to "custom" when DefaultBackground is unset
	bgCfg := &config.Config{
		MasterKey:          masterKey,
		SessionSecret:      []byte("session-secret-key-for-unit-tests"),
		BackgroundImageURL: "https://cdn.example.com/bg.webp",
	}
	bgBrand := bgCfg.PublicBranding()
	if bgBrand.DefaultBackground != "custom" || bgBrand.BackgroundImageURL != "https://cdn.example.com/bg.webp" {
		t.Fatalf("expected custom background defaults, got %+v", bgBrand)
	}
	if got := config.SanitizeBackgroundPreset("invalid_preset", false); got != "minimal" {
		t.Fatalf("expected invalid preset to fallback to minimal, got %q", got)
	}

	// Shared brand SVG icon & favicon endpoints with CORS
	for _, path := range []string{"/brand/icon.svg", "/brand/icon-mono.svg", "/favicon.svg"} {
		reqSVG := httptest.NewRequest(http.MethodGet, path, nil)
		reqSVG.Header.Set("Origin", "https://play.example.com")
		recSVG := httptest.NewRecorder()
		srvCustom.Handler().ServeHTTP(recSVG, reqSVG)
		if recSVG.Code != http.StatusOK || !strings.Contains(recSVG.Header().Get("Content-Type"), "image/svg+xml") || !strings.Contains(recSVG.Body.String(), "<svg") {
			t.Fatalf("expected valid SVG on %s, got %d ct=%q", path, recSVG.Code, recSVG.Header().Get("Content-Type"))
		}
		if recSVG.Header().Get("Access-Control-Allow-Origin") != "https://play.example.com" {
			t.Fatalf("expected CORS header on %s, got %q", path, recSVG.Header().Get("Access-Control-Allow-Origin"))
		}
	}

	// English OAuth error HTML via Accept-Language
	reqOAuthEN := httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil)
	reqOAuthEN.Header.Set("Accept-Language", "en-US,en;q=0.9")
	recOAuthEN := httptest.NewRecorder()
	srvCustom.Handler().ServeHTTP(recOAuthEN, reqOAuthEN)
	if !strings.Contains(recOAuthEN.Body.String(), `lang="en"`) || !strings.Contains(recOAuthEN.Body.String(), "ACME Console") {
		t.Fatalf("expected English OAuth error HTML, got %q", recOAuthEN.Body.String())
	}

	// English OTP email via X-Citadel-Lang header
	reqSendEN := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/send-code",
		strings.NewReader(`{"email":"enuser@example.com","client_id":"cit_app_inkplay"}`))
	reqSendEN.Header.Set("Content-Type", "application/json")
	reqSendEN.Header.Set("X-Citadel-Lang", "en")
	reqSendEN.RemoteAddr = "198.51.100.89:9000"
	recSendEN := httptest.NewRecorder()
	srvCustom.Handler().ServeHTTP(recSendEN, reqSendEN)
	if recSendEN.Code != http.StatusOK || len(mm.Sent()) == 0 || !strings.Contains(mm.Sent()[len(mm.Sent())-1].Subject, "Email Verification Code") {
		t.Fatalf("expected English OTP email, code=%d sent=%+v", recSendEN.Code, mm.Sent())
	}

	// HTML head injection check
	recHTML := httptest.NewRecorder()
	srvCustom.Handler().ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "/login", nil))
	htmlBody := recHTML.Body.String()
	if !strings.Contains(htmlBody, "<title>ACME · 统一身份与权限中心</title>") {
		t.Fatalf("expected ACME title in injected HTML, got %q", htmlBody)
	}
	if !strings.Contains(htmlBody, `<script id="citadel-branding" type="application/json">`) || !strings.Contains(htmlBody, `"name":"ACME"`) {
		t.Fatalf("expected embedded branding JSON in HTML, got %q", htmlBody)
	}

	// OAuth error HTML uses custom brand
	recOAuthErr := httptest.NewRecorder()
	srvCustom.Handler().ServeHTTP(recOAuthErr, httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil))
	if !strings.Contains(recOAuthErr.Body.String(), " - ACME</title>") || !strings.Contains(recOAuthErr.Body.String(), "ACME 控制台") {
		t.Fatalf("expected ACME brand in OAuth error page, got %q", recOAuthErr.Body.String())
	}

	// Duplicate email error uses custom brand
	u := seedUser(t, stCustom, "dup@example.com", "DupSecret!123", store.GlobalRoleUser)
	recDup := httptest.NewRecorder()
	reqDup := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/send-code",
		strings.NewReader(`{"email":"dup@example.com","client_id":"cit_app_inkplay"}`))
	reqDup.Header.Set("Content-Type", "application/json")
	reqDup.RemoteAddr = "198.51.100.88:9000"
	srvCustom.Handler().ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusConflict || !strings.Contains(recDup.Body.String(), "ACME") {
		t.Fatalf("expected 409 mentioning ACME, got %d %s", recDup.Code, recDup.Body.String())
	}

	// TOTP setup uses custom issuer
	_, otpauthURL, _, _, err := authCustom.SetupTOTP(context.Background(), &u)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	if !strings.Contains(otpauthURL, "issuer=ACME") {
		t.Fatalf("expected issuer=ACME in otpauth URL, got %q", otpauthURL)
	}

	// 3. XSS safety when BrandName contains HTML/script-closing characters
	xssCfg := &config.Config{
		MasterKey:     masterKey,
		SessionSecret: []byte("session-secret-key-for-unit-tests"),
		BrandName:     `ACME</script><img src=x>`,
	}
	srvXSS := New(xssCfg, store.NewMemoryStore(), auth.NewService(xssCfg, store.NewMemoryStore()), mockDist)
	recXSS := httptest.NewRecorder()
	srvXSS.Handler().ServeHTTP(recXSS, httptest.NewRequest(http.MethodGet, "/login", nil))
	xssHTML := recXSS.Body.String()
	if strings.Contains(xssHTML, "</script><img") {
		t.Fatalf("unescaped script break-out detected in HTML: %q", xssHTML)
	}
}

func TestOAuthCORSTauriAndExtraOrigins(t *testing.T) {
	srv, _, cfg := newTestServer(t)

	// 1. Before any native/loopback app is registered, Tauri origins are NOT allowed.
	for _, origin := range []string{"tauri://localhost", "https://tauri.localhost", "http://tauri.localhost"} {
		req := httptest.NewRequest(http.MethodOptions, "/oauth/token", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204 preflight, got %d", rec.Code)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("expected no ACAO for %s without native client app, got %q", origin, got)
		}
	}

	// 2. Register an app declaring custom scheme + loopback OAuth redirect URIs (OmniVault / OmniReader).
	regPayload := `{
		"app_id":"omnivault",
		"name":"OmniVault",
		"public_url":"https://read.example.com",
		"api_origin":"https://library.example.com",
		"admin_path":"/vault/",
		"upstream_url":"http://127.0.0.1:8091",
		"login_policy":"open",
		"registration_policy":"open",
		"oauth_redirect_uris":[
			"https://read.example.com/auth/callback",
			"omnireader://auth/callback",
			"http://127.0.0.1:14290/auth/callback"
		]
	}`
	regReq := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(regPayload))
	regReq.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	regRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusOK {
		t.Fatalf("register omnivault failed: %d %s", regRec.Code, regRec.Body.String())
	}

	// Allowed origins on public OAuth endpoints (/oauth/token, /oauth/revoke, /api/v1/oauth/userinfo)
	allowedOrigins := []string{
		"tauri://localhost",
		"http://tauri.localhost",
		"https://tauri.localhost",
		"https://read.example.com",
		"https://library.example.com",
	}
	for _, endpoint := range []string{"/oauth/token", "/oauth/revoke", "/api/v1/oauth/userinfo"} {
		for _, origin := range allowedOrigins {
			req := httptest.NewRequest(http.MethodOptions, endpoint, nil)
			req.Header.Set("Origin", origin)
			req.Header.Set("Access-Control-Request-Method", "POST")
			req.Header.Set("Access-Control-Request-Headers", "Content-Type")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("OPTIONS %s origin=%s got %d, want 204", endpoint, origin, rec.Code)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Fatalf("OPTIONS %s origin=%s ACAO=%q, want %q", endpoint, origin, got, origin)
			}
			if gotCreds := rec.Header().Get("Access-Control-Allow-Credentials"); gotCreds != "" {
				t.Fatalf("OPTIONS %s must never set Access-Control-Allow-Credentials, got %q", endpoint, gotCreds)
			}
			if !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "X-Citadel-Lang") {
				t.Fatalf("expected X-Citadel-Lang in Allow-Headers, got %q", rec.Header().Get("Access-Control-Allow-Headers"))
			}
		}
	}

	// Untrusted / malformed origins must remain rejected
	deniedOrigins := []string{
		"tauri://evil.com",
		"https://tauri.localhost.evil.com",
		"https://evil.com",
		"tauri://localhost/path",
		"null",
	}
	for _, origin := range deniedOrigins {
		req := httptest.NewRequest(http.MethodOptions, "/oauth/token", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("denied origin %q unexpectedly got ACAO=%q", origin, got)
		}
	}

	// Console session APIs must never expose ACAO or ACAC to Tauri origins
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.Header.Set("Origin", "tauri://localhost")
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, meReq)
	if meRec.Header().Get("Access-Control-Allow-Origin") != "" || meRec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("console /api/v1/auth/me must not expose CORS headers: ACAO=%q ACAC=%q",
			meRec.Header().Get("Access-Control-Allow-Origin"), meRec.Header().Get("Access-Control-Allow-Credentials"))
	}

	// 3. Explicit CITADEL_CORS_EXTRA_ORIGINS works even without native apps registered
	srvExtra, _, cfgExtra := newTestServer(t)
	cfgExtra.CORSExtraOrigins = []string{"app://custom-desktop/", "tauri://localhost"}
	for _, origin := range []string{"app://custom-desktop", "tauri://localhost"} {
		req := httptest.NewRequest(http.MethodOptions, "/oauth/token", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		srvExtra.Handler().ServeHTTP(rec, req)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("extra origin %s got ACAO=%q, want %q", origin, got, origin)
		}
	}
}

func TestOAuthRevokeFlow(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	user := seedUser(t, st, "reader@example.com", "ReaderPass!123", store.GlobalRoleUser)
	sid, _ := loginCookieAndCSRF(t, srv, user.Email, "ReaderPass!123")

	// Register OmniVault with custom scheme redirect URI
	regPayload := `{
		"app_id":"omnivault",
		"name":"OmniVault",
		"public_url":"https://read.example.com",
		"admin_path":"/vault/",
		"upstream_url":"http://127.0.0.1:8091",
		"login_policy":"open",
		"oauth_redirect_uris":["omnireader://auth/callback"]
	}`
	regReq := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(regPayload))
	regReq.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	regRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusOK {
		t.Fatalf("register omnivault: %d %s", regRec.Code, regRec.Body.String())
	}
	if _, err := st.UpdateAppLoginPolicy(context.Background(), "omnivault", store.LoginPolicyOpen); err != nil {
		t.Fatalf("open omnivault login policy: %v", err)
	}

	issuePair := func() (string, string) {
		verifier := "desktop-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz"
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])

		authURL := "/oauth/authorize?response_type=code&client_id=cit_app_omnivault&redirect_uri=" +
			url.QueryEscape("omnireader://auth/callback") +
			"&state=st123&code_challenge=" + url.QueryEscape(challenge) +
			"&code_challenge_method=S256"
		authReq := httptest.NewRequest(http.MethodGet, authURL, nil)
		authReq.AddCookie(sid)
		authRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(authRec, authReq)
		if authRec.Code != http.StatusFound {
			t.Fatalf("authorize expected 302, got %d %s", authRec.Code, authRec.Body.String())
		}
		loc, err := url.Parse(authRec.Header().Get("Location"))
		if err != nil || loc.Scheme != "omnireader" || loc.Query().Get("code") == "" {
			t.Fatalf("unexpected custom-scheme callback location: %q", authRec.Header().Get("Location"))
		}

		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("client_id", "cit_app_omnivault")
		form.Set("code", loc.Query().Get("code"))
		form.Set("redirect_uri", "omnireader://auth/callback")
		form.Set("code_verifier", verifier)
		tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokReq.Header.Set("Origin", "tauri://localhost")
		tokRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(tokRec, tokReq)
		if tokRec.Code != http.StatusOK {
			t.Fatalf("token exchange failed: %d %s", tokRec.Code, tokRec.Body.String())
		}
		if tokRec.Header().Get("Access-Control-Allow-Origin") != "tauri://localhost" {
			t.Fatalf("expected tauri ACAO on POST /oauth/token, got %q", tokRec.Header().Get("Access-Control-Allow-Origin"))
		}
		var body struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal(tokRec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.AccessToken, body.RefreshToken
	}

	at1, rt1 := issuePair()

	// Cross-client revoke attempt with another valid client_id must NOT revoke the token
	wrongForm := url.Values{}
	wrongForm.Set("token", rt1)
	wrongForm.Set("client_id", "cit_app_inkplay")
	wrongReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(wrongForm.Encode()))
	wrongReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrongRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wrongRec, wrongReq)
	if wrongRec.Code != http.StatusOK {
		t.Fatalf("RFC 7009 cross-client revoke should return 200, got %d", wrongRec.Code)
	}

	// Token is still valid on userinfo
	uiReq := httptest.NewRequest(http.MethodGet, "/api/v1/oauth/userinfo", nil)
	uiReq.Header.Set("Authorization", "Bearer "+at1)
	uiRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("token should still be active after mismatched client_id revoke, got %d", uiRec.Code)
	}

	// Revoke refresh_token with matching client_id from Tauri origin
	revForm := url.Values{}
	revForm.Set("token", rt1)
	revForm.Set("token_type_hint", "refresh_token")
	revForm.Set("client_id", "cit_app_omnivault")
	revReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(revForm.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.Header.Set("Origin", "tauri://localhost")
	revRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK || revRec.Header().Get("Access-Control-Allow-Origin") != "tauri://localhost" {
		t.Fatalf("revoke failed: code=%d acao=%q body=%s", revRec.Code, revRec.Header().Get("Access-Control-Allow-Origin"), revRec.Body.String())
	}

	// Access token & refresh token must now both be rejected
	uiReq2 := httptest.NewRequest(http.MethodGet, "/api/v1/oauth/userinfo", nil)
	uiReq2.Header.Set("Authorization", "Bearer "+at1)
	uiRec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec2, uiReq2)
	if uiRec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on revoked access token, got %d", uiRec2.Code)
	}

	refForm := url.Values{}
	refForm.Set("grant_type", "refresh_token")
	refForm.Set("client_id", "cit_app_omnivault")
	refForm.Set("refresh_token", rt1)
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on revoked refresh token, got %d %s", refRec.Code, refRec.Body.String())
	}

	// Revoking via JSON using access_token also revokes token pair
	at2, _ := issuePair()
	revJSONReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(`{"token":"`+at2+`","token_type_hint":"access_token"}`))
	revJSONReq.Header.Set("Content-Type", "application/json")
	revJSONRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(revJSONRec, revJSONReq)
	if revJSONRec.Code != http.StatusOK {
		t.Fatalf("JSON revoke failed: %d %s", revJSONRec.Code, revJSONRec.Body.String())
	}
	uiReq3 := httptest.NewRequest(http.MethodGet, "/api/v1/oauth/userinfo", nil)
	uiReq3.Header.Set("Authorization", "Bearer "+at2)
	uiRec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uiRec3, uiReq3)
	if uiRec3.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after access_token revoke, got %d", uiRec3.Code)
	}

	// Idempotent unknown token & validation errors
	unkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unkRec, httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(`{"token":"cit_rt_nonexistent"}`)))
	if unkRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for unknown token per RFC 7009, got %d", unkRec.Code)
	}
	emptyRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(emptyRec, httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(`{}`)))
	if emptyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing token, got %d", emptyRec.Code)
	}
	badClientRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badClientRec, httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(`{"token":"cit_rt_x","client_id":"cit_app_unknown"}`)))
	if badClientRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown client_id, got %d", badClientRec.Code)
	}
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/oauth/revoke", nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /oauth/revoke, got %d", getRec.Code)
	}
}

func TestAuthMeSanitizesRedirect(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	user := seedUser(t, st, "me-rd@example.com", "MeRdPass!123", store.GlobalRoleUser)
	sid, _ := loginCookieAndCSRF(t, srv, user.Email, "MeRdPass!123")

	regPayload := `{
		"app_id":"omnivault",
		"name":"OmniVault",
		"public_url":"https://read.example.com",
		"admin_path":"/vault/",
		"upstream_url":"http://127.0.0.1:8091",
		"login_policy":"open"
	}`
	regReq := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(regPayload))
	regReq.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	regRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusOK {
		t.Fatalf("register omnivault: %d %s", regRec.Code, regRec.Body.String())
	}
	if _, err := st.UpdateAppLoginPolicy(context.Background(), "omnivault", store.LoginPolicyOpen); err != nil {
		t.Fatalf("open omnivault login policy: %v", err)
	}

	cases := []struct {
		rawRD string
		want  string
	}{
		{"/vault/", "/vault/"},
		{"/oauth/authorize?client_id=cit_app_omnivault", "/oauth/authorize?client_id=cit_app_omnivault"},
		{"https://read.example.com/library", "https://read.example.com/library"},
		{"https://evil.com/phish", "/"},
		{"//evil.com/phish", "/"},
		{"javascript:alert(1)", "/"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me?rd="+url.QueryEscape(tc.rawRD), nil)
		req.AddCookie(sid)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/auth/me?rd=%q got %d", tc.rawRD, rec.Code)
		}
		var body struct {
			Authenticated bool   `json:"authenticated"`
			RedirectTo    string `json:"redirect_to"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if !body.Authenticated || body.RedirectTo != tc.want {
			t.Fatalf("me?rd=%q -> redirect_to=%q, want %q", tc.rawRD, body.RedirectTo, tc.want)
		}
	}
}

func TestPublicAppsCatalogExcludesInternalFields(t *testing.T) {
	srv, _, cfg := newTestServer(t)
	cfg.CORSExtraOrigins = []string{"https://portal.example.com"}

	// Register one public app and one internal-only app (no public_url)
	for _, payload := range []string{
		`{
			"app_id":"omnivault",
			"name":"OmniVault",
			"description":"Personal Book Library",
			"icon_url":"https://admin.example.com/brand/icon.svg",
			"public_url":"https://read.example.com",
			"admin_path":"/library/",
			"upstream_url":"http://127.0.0.1:8091",
			"health_url":"http://127.0.0.1:8091/healthz",
			"login_policy":"open"
		}`,
		`{
			"app_id":"internalops",
			"name":"Internal Ops",
			"admin_path":"/ops/",
			"upstream_url":"http://127.0.0.1:8099",
			"login_policy":"disabled"
		}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/public/apps", nil)
	req.Header.Set("Origin", "https://portal.example.com")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/public/apps got %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://portal.example.com" {
		t.Fatalf("expected CORS ACAO for portal.example.com, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("public apps endpoint must never set ACAC")
	}
	raw := rec.Body.String()
	for _, forbidden := range []string{"admin_path", "upstream_url", "health_url", "oauth_client_id", "internalops", "/library/", "127.0.0.1"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("public apps leaked sensitive/internal field %q in %s", forbidden, raw)
		}
	}
	var parsed struct {
		Apps []publicAppSummary `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	foundOmni := false
	for _, a := range parsed.Apps {
		if a.AppID == "omnivault" && a.PublicURL == "https://read.example.com" && a.Name == "OmniVault" {
			foundOmni = true
		}
	}
	if !foundOmni {
		t.Fatalf("expected omnivault in public apps, got %+v", parsed.Apps)
	}

	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/api/v1/public/apps", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /api/v1/public/apps, got %d", postRec.Code)
	}
}

func TestAdminUpdateAppPortalAndPublicOrdering(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	seedUser(t, st, "admin@example.com", "AdminPass!2345", store.GlobalRoleSuperAdmin)
	cookie, csrf := loginCookieAndCSRF(t, srv, "admin@example.com", "AdminPass!2345")

	for _, payload := range []string{
		`{"app_id":"alpha","name":"Alpha","description":"Alpha default","public_url":"https://alpha.example.com","upstream_url":"http://127.0.0.1:9001"}`,
		`{"app_id":"beta","name":"Beta","description":"Beta default","public_url":"https://beta.example.com","upstream_url":"http://127.0.0.1:9002"}`,
		`{"app_id":"hidden","name":"Hidden","description":"Hidden default","public_url":"https://hidden.example.com","upstream_url":"http://127.0.0.1:9003"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("register failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Invalid accent should return 400
	badReq := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/apps/beta/portal", strings.NewReader(`{"public_meta":{"accent":"neon"}}`))
	badReq.AddCookie(cookie)
	badReq.Header.Set("X-CSRF-Token", csrf)
	badRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid accent, got %d", badRec.Code)
	}

	// Update beta sort order=-10 (ahead of default 0) with bilingual metadata, alpha sort order=20, hidden visible=false
	updates := map[string]string{
		"beta": `{
			"public_visible": true,
			"public_sort_order": -10,
			"public_meta": {
				"accent": "teal",
				"title": {"zh": "贝塔阅读", "en": "Beta Reader"},
				"tag": {"zh": "阅读", "en": "Reading"},
				"description": {"zh": "中文简介", "en": "English summary"}
			}
		}`,
		"alpha": `{
			"public_visible": true,
			"public_sort_order": 20,
			"public_meta": {"accent": "blue", "tag": {"zh": "博客", "en": "Blog"}}
		}`,
		"hidden": `{"public_visible": false, "public_sort_order": -100}`,
	}
	for appID, body := range updates {
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/apps/"+appID+"/portal", strings.NewReader(body))
		req.AddCookie(cookie)
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("PATCH portal %s failed: %d %s", appID, rec.Code, rec.Body.String())
		}
	}

	// Re-registering beta with default preserve_policy=true must NOT wipe admin-edited portal metadata.
	reregReq := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{"app_id":"beta","name":"Beta","description":"Beta restarted","public_url":"https://beta.example.com","upstream_url":"http://127.0.0.1:9002"}`))
	reregReq.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	reregRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(reregRec, reregReq)
	if reregRec.Code != http.StatusOK {
		t.Fatalf("reregister beta failed: %d %s", reregRec.Code, reregRec.Body.String())
	}

	// Verify GET /api/v1/public/apps excludes hidden and orders beta (10) before alpha (20) with bilingual metadata intact.
	pubRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pubRec, httptest.NewRequest(http.MethodGet, "/api/v1/public/apps", nil))
	if pubRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/public/apps failed: %d %s", pubRec.Code, pubRec.Body.String())
	}
	var parsed struct {
		Apps []publicAppSummary `json:"apps"`
	}
	if err := json.Unmarshal(pubRec.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	betaIdx, alphaIdx := -1, -1
	for i, a := range parsed.Apps {
		if a.AppID == "hidden" {
			t.Fatalf("hidden app must be excluded from /api/v1/public/apps")
		}
		if a.AppID == "beta" {
			betaIdx = i
		}
		if a.AppID == "alpha" {
			alphaIdx = i
		}
	}
	if betaIdx != 0 || alphaIdx <= betaIdx {
		t.Fatalf("expected beta first (-10) and alpha after (20), got betaIdx=%d alphaIdx=%d apps=%+v", betaIdx, alphaIdx, parsed.Apps)
	}
	if parsed.Apps[betaIdx].PublicMeta == nil || parsed.Apps[betaIdx].PublicMeta.Title.ZH != "贝塔阅读" || parsed.Apps[betaIdx].PublicMeta.Accent != "teal" {
		t.Fatalf("expected preserved bilingual public_meta on beta, got %+v", parsed.Apps[betaIdx].PublicMeta)
	}
}

func TestSecurityHardeningRegressions(t *testing.T) {
	srv, st, cfg := newTestServer(t)

	// 1. ClientIP: ignore spoofed XFF on direct non-proxy peer; use rightmost XFF behind loopback proxy; support TrustedIPHeader
	directReq := httptest.NewRequest(http.MethodGet, "/", nil)
	directReq.RemoteAddr = "198.51.100.9:54321"
	directReq.Header.Set("X-Forwarded-For", "1.1.1.1")
	directReq.Header.Set("CF-Connecting-IP", "8.8.8.8")
	if got := srv.auth.ClientIP(directReq); got != "198.51.100.9" {
		t.Fatalf("direct peer must ignore spoofed proxy headers, got %q", got)
	}

	proxyReq := httptest.NewRequest(http.MethodGet, "/", nil)
	proxyReq.RemoteAddr = "127.0.0.1:12345"
	proxyReq.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.55")
	if got := srv.auth.ClientIP(proxyReq); got != "203.0.113.55" {
		t.Fatalf("loopback proxy must extract rightmost XFF IP, got %q", got)
	}

	cfg.TrustedIPHeader = "CF-Connecting-IP"
	cfReq := httptest.NewRequest(http.MethodGet, "/", nil)
	cfReq.RemoteAddr = "127.0.0.1:12345"
	cfReq.Header.Set("CF-Connecting-IP", "203.0.113.77")
	cfReq.Header.Set("X-Forwarded-For", "1.1.1.1")
	if got := srv.auth.ClientIP(cfReq); got != "203.0.113.77" {
		t.Fatalf("configured TrustedIPHeader behind loopback must return CF IP, got %q", got)
	}
	cfg.TrustedIPHeader = ""

	// 2. 2FA setup bypass blocked: active TOTP user cannot overwrite enabled TOTP via /security/totp/setup
	u := seedUser(t, st, "sec-hardening@example.com", "StrongPass!234", store.GlobalRoleUser)
	cookie, csrf := loginCookieAndCSRF(t, srv, u.Email, "StrongPass!234")

	reqSetup1 := httptest.NewRequest(http.MethodPost, "/api/v1/security/totp/setup", strings.NewReader(`{"password":"StrongPass!234"}`))
	reqSetup1.AddCookie(cookie)
	reqSetup1.Header.Set("X-CSRF-Token", csrf)
	recSetup1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSetup1, reqSetup1)
	if recSetup1.Code != http.StatusOK {
		t.Fatalf("first totp setup failed: %d %s", recSetup1.Code, recSetup1.Body.String())
	}
	var setup1 struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(recSetup1.Body.Bytes(), &setup1)
	liveCode, err := totp.GenerateCode(setup1.Secret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	reqEn := httptest.NewRequest(http.MethodPost, "/api/v1/security/totp/enable", strings.NewReader(`{"code":"`+liveCode+`"}`))
	reqEn.AddCookie(cookie)
	reqEn.Header.Set("X-CSRF-Token", csrf)
	recEn := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEn, reqEn)
	if recEn.Code != http.StatusOK {
		t.Fatalf("totp enable failed: %d %s", recEn.Code, recEn.Body.String())
	}

	reqBypass := httptest.NewRequest(http.MethodPost, "/api/v1/security/totp/setup", strings.NewReader(`{"password":"StrongPass!234"}`))
	reqBypass.AddCookie(cookie)
	reqBypass.Header.Set("X-CSRF-Token", csrf)
	recBypass := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBypass, reqBypass)
	if recBypass.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when calling totp/setup with active TOTP, got %d %s", recBypass.Code, recBypass.Body.String())
	}
	totpAfter, _ := st.GetTOTP(context.Background(), u.ID)
	if totpAfter == nil || !totpAfter.Enabled {
		t.Fatalf("TOTP must remain enabled after rejected re-setup")
	}

	// 3. MFA challenge burns after 5 failed attempts on a single mfa_token
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"sec-hardening@example.com","password":"StrongPass!234"}`))
	reqLogin.Header.Set("Content-Type", "application/json")
	reqLogin.RemoteAddr = "127.0.0.1:4444"
	recLogin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLogin, reqLogin)
	var mfaResp struct {
		MFAToken string `json:"mfa_token"`
	}
	_ = json.Unmarshal(recLogin.Body.Bytes(), &mfaResp)
	if mfaResp.MFAToken == "" {
		t.Fatalf("expected mfa_token, got %s", recLogin.Body.String())
	}
	for i := 0; i < 5; i++ {
		badMFA := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", strings.NewReader(`{"mfa_token":"`+mfaResp.MFAToken+`","code":"000000"}`))
		badMFA.Header.Set("Content-Type", "application/json")
		badMFA.RemoteAddr = "203.0.113.10:1234"
		recBad := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recBad, badMFA)
		if recBad.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, recBad.Code)
		}
	}
	// 6th attempt even with valid code must fail because challenge was burned
	validNow, _ := totp.GenerateCode(setup1.Secret, time.Now().UTC())
	burnedMFA := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", strings.NewReader(`{"mfa_token":"`+mfaResp.MFAToken+`","code":"`+validNow+`"}`))
	burnedMFA.Header.Set("Content-Type", "application/json")
	burnedMFA.RemoteAddr = "203.0.113.11:1234"
	recBurned := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBurned, burnedMFA)
	if recBurned.Code != http.StatusUnauthorized {
		t.Fatalf("expected burned mfa_token to return 401, got %d %s", recBurned.Code, recBurned.Body.String())
	}

	// 4. Passkey login begin must not enumerate nonexistent emails
	pkReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkey/login/begin", strings.NewReader(`{"email":"nobody-exists@example.com"}`))
	pkReq.Header.Set("Content-Type", "application/json")
	pkReq.RemoteAddr = "203.0.113.22:1234"
	pkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pkRec, pkReq)
	if pkRec.Code != http.StatusOK {
		t.Fatalf("passkey begin for unknown email must return 200 discoverable ceremony, got %d %s", pkRec.Code, pkRec.Body.String())
	}

	// 5. POST /api/v1/auth/logout enforces CSRF token
	reqLogoutNoCSRF := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	reqLogoutNoCSRF.AddCookie(cookie)
	recLogoutNoCSRF := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLogoutNoCSRF, reqLogoutNoCSRF)
	if recLogoutNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/auth/logout without CSRF must return 403, got %d", recLogoutNoCSRF.Code)
	}

	// 6. POST /internal/v1/oauth/token rejects unauthenticated callers (401)
	extTok := httptest.NewRequest(http.MethodPost, "/internal/v1/oauth/token", strings.NewReader(`{"grant_type":"refresh_token"}`))
	extTok.RemoteAddr = "198.51.100.88:5555"
	recExtTok := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recExtTok, extTok)
	if recExtTok.Code != http.StatusUnauthorized {
		t.Fatalf("caller without secret on /internal/v1/oauth/token must get 401, got %d", recExtTok.Code)
	}

	// 7. Password change revokes active OAuth tokens & rejects >128-char passwords
	now := time.Now().UTC()
	refExp := now.Add(24 * time.Hour)
	_ = st.CreateOAuthToken(context.Background(), store.OAuthToken{
		ID:               uuid.New(),
		UserID:           u.ID,
		AppID:            "inkplay",
		AccessTokenHash:  crypto.HashToken("cit_at_revoke_on_pw_change"),
		RefreshTokenHash: crypto.HashToken("cit_rt_revoke_on_pw_change"),
		Scopes:           []string{"profile"},
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refExp,
	})
	longPw := strings.Repeat("A", 129)
	reqLong := httptest.NewRequest(http.MethodPost, "/api/v1/security/password", strings.NewReader(`{"current_password":"StrongPass!234","new_password":"`+longPw+`"}`))
	reqLong.AddCookie(cookie)
	reqLong.Header.Set("X-CSRF-Token", csrf)
	recLong := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLong, reqLong)
	if recLong.Code != http.StatusBadRequest {
		t.Fatalf("password >128 chars must return 400, got %d", recLong.Code)
	}

	reqChPw := httptest.NewRequest(http.MethodPost, "/api/v1/security/password", strings.NewReader(`{"current_password":"StrongPass!234","new_password":"NewStrongPass!567"}`))
	reqChPw.AddCookie(cookie)
	reqChPw.Header.Set("X-CSRF-Token", csrf)
	recChPw := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recChPw, reqChPw)
	if recChPw.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", recChPw.Code, recChPw.Body.String())
	}
	tokAfter, _ := st.GetOAuthTokenByAccessHash(context.Background(), crypto.HashToken("cit_at_revoke_on_pw_change"))
	if tokAfter == nil || tokAfter.RevokedAt == nil {
		t.Fatalf("OAuth token must be revoked after password change")
	}

	// 8. Register app rejects javascript: public_url
	badApp := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{"app_id":"evilapp","name":"Evil","public_url":"javascript:alert(1)","upstream_url":"http://127.0.0.1:9999"}`))
	badApp.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recBadApp := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadApp, badApp)
	if recBadApp.Code != http.StatusBadRequest {
		t.Fatalf("register with javascript: public_url must return 400, got %d", recBadApp.Code)
	}
}

func TestSecurityHardeningBatch2(t *testing.T) {
	st := store.NewMemoryStore()
	seedTestApps(t, st)
	cfg := &config.Config{
		MasterKey:         [32]byte{9, 8, 7, 6},
		SessionSecret:     []byte("batch2-session-secret-key-012345"),
		InternalSecret:    "batch2-internal-secret",
		HeaderHMACSecret:  "batch2-hmac-secret",
		PublicURL:         "https://admin.example.com",
		WebAuthnRPID:      "example.com",
		WebAuthnOrigins:   []string{"https://admin.example.com"},
		AllowRegistration: false,
	}
	authSvc := auth.NewService(cfg, st)
	mockTS := &turnstile.MockVerifier{}
	fakeFS := fstest.MapFS{
		"dist/index.html": {Data: []byte("<!doctype html><html><head><title>Citadel · 统一身份与权限中心</title><script>console.log('boot');</script></head><body></body></html>")},
	}
	srv := New(cfg, st, authSvc, fakeFS, WithTurnstile(mockTS))

	// 1. Branding exposes allow_registration=false & CSP/HSTS headers are present without script unsafe-inline
	recBrand := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBrand, httptest.NewRequest(http.MethodGet, "/api/v1/public/branding", nil))
	if recBrand.Code != http.StatusOK {
		t.Fatalf("branding status=%d", recBrand.Code)
	}
	var brand config.Branding
	if err := json.Unmarshal(recBrand.Body.Bytes(), &brand); err != nil {
		t.Fatalf("decode branding: %v", err)
	}
	if brand.AllowRegistration {
		t.Fatalf("expected allow_registration=false in public branding")
	}
	csp := recBrand.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "'sha256-") || strings.Contains(strings.Split(csp, "style-src")[0], "'unsafe-inline'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if hsts := recBrand.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("expected HSTS header on https config, got %q", hsts)
	}

	// 2. Register send-code fails closed with 403 before invoking Turnstile when disabled
	recReg := httptest.NewRecorder()
	reqReg := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register/send-code", strings.NewReader(`{"email":"new@example.com"}`))
	reqReg.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(recReg, reqReg)
	if recReg.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when registration disabled, got %d %s", recReg.Code, recReg.Body.String())
	}
	if len(mockTS.Calls) != 0 {
		t.Fatalf("turnstile should not be called when registration is disabled, got %d calls", len(mockTS.Calls))
	}

	// 3. Create super_admin, admin1, admin2, normal user
	pwHash, _ := crypto.HashPassword("ValidPass!234")
	superU, _ := st.CreateUser(context.Background(), store.User{Email: "super@example.com", Name: "Super", PasswordHash: pwHash, GlobalRole: store.GlobalRoleSuperAdmin})
	admin1, _ := st.CreateUser(context.Background(), store.User{Email: "admin1@example.com", Name: "Admin1", PasswordHash: pwHash, GlobalRole: store.GlobalRoleAdmin})
	admin2, _ := st.CreateUser(context.Background(), store.User{Email: "admin2@example.com", Name: "Admin2", PasswordHash: pwHash, GlobalRole: store.GlobalRoleAdmin})
	normalU, _ := st.CreateUser(context.Background(), store.User{Email: "user@example.com", Name: "Normal", PasswordHash: pwHash, GlobalRole: store.GlobalRoleUser})

	loginUser := func(email string) (*http.Cookie, string) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"`+email+`","password":"ValidPass!234"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "203.0.113.55:1234"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", email, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return findSessionCookie(rec.Result().Cookies()), out["csrf_token"].(string)
	}

	// 4. GET /api/v1/launcher redacts internal app fields for normal users
	userCookie, _ := loginUser(normalU.Email)
	reqLaunch := httptest.NewRequest(http.MethodGet, "/api/v1/launcher", nil)
	reqLaunch.AddCookie(userCookie)
	recLaunch := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recLaunch, reqLaunch)
	if recLaunch.Code != http.StatusOK {
		t.Fatalf("launcher failed: %d", recLaunch.Code)
	}
	launchBody := recLaunch.Body.String()
	for _, forbiddenField := range []string{"upstream_url", "health_url", "oauth_redirect_uris", "defined_roles", "/play/"} {
		if strings.Contains(launchBody, forbiddenField) {
			t.Fatalf("launcher leaked internal field %q to non-admin user: %s", forbiddenField, launchBody)
		}
	}

	// 5. Regular admin cannot create admin, modify/reset another admin, or touch super_admin grants
	admin1Cookie, admin1CSRF := loginUser(admin1.Email)
	reqCreateAdmin := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", strings.NewReader(`{"email":"newadm@example.com","name":"NewAdm","password":"ValidPass!234","global_role":"admin"}`))
	reqCreateAdmin.AddCookie(admin1Cookie)
	reqCreateAdmin.Header.Set("X-CSRF-Token", admin1CSRF)
	recCreateAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCreateAdmin, reqCreateAdmin)
	if recCreateAdmin.Code != http.StatusForbidden {
		t.Fatalf("regular admin creating admin must get 403, got %d", recCreateAdmin.Code)
	}

	reqResetPeer := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/"+admin2.ID.String()+"/reset-password", strings.NewReader(`{}`))
	reqResetPeer.AddCookie(admin1Cookie)
	reqResetPeer.Header.Set("X-CSRF-Token", admin1CSRF)
	recResetPeer := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recResetPeer, reqResetPeer)
	if recResetPeer.Code != http.StatusForbidden {
		t.Fatalf("regular admin resetting peer admin must get 403, got %d", recResetPeer.Code)
	}

	reqGrantSuper := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+superU.ID.String()+"/grants/inkplay", strings.NewReader(`{"allow_login":false,"allow_admin":false,"app_role":"viewer"}`))
	reqGrantSuper.AddCookie(admin1Cookie)
	reqGrantSuper.Header.Set("X-CSRF-Token", admin1CSRF)
	recGrantSuper := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGrantSuper, reqGrantSuper)
	if recGrantSuper.Code != http.StatusForbidden {
		t.Fatalf("regular admin modifying super_admin grant must get 403, got %d", recGrantSuper.Code)
	}

	reqBadPerm := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+normalU.ID.String()+"/grants/inkplay", strings.NewReader(`{"allow_login":true,"allow_admin":false,"app_role":"viewer","custom_permissions":["bad,comma"]}`))
	reqBadPerm.AddCookie(admin1Cookie)
	reqBadPerm.Header.Set("X-CSRF-Token", admin1CSRF)
	recBadPerm := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadPerm, reqBadPerm)
	if recBadPerm.Code != http.StatusBadRequest {
		t.Fatalf("grant with comma in custom_permissions must return 400, got %d", recBadPerm.Code)
	}

	// 6. Atomic OAuth refresh token rotation + userinfo respects allow_login + oversized scope rejected
	now := time.Now().UTC()
	refExp := now.Add(24 * time.Hour)
	_ = st.CreateOAuthToken(context.Background(), store.OAuthToken{
		ID:               uuid.New(),
		UserID:           normalU.ID,
		AppID:            "inkplay",
		AccessTokenHash:  crypto.HashToken("cit_at_atomic_test"),
		RefreshTokenHash: crypto.HashToken("cit_rt_atomic_test"),
		Scopes:           []string{"profile"},
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refExp,
	})
	refBody := `{"grant_type":"refresh_token","client_id":"cit_app_inkplay","refresh_token":"cit_rt_atomic_test"}`
	recRef1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRef1, httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refBody)))
	if recRef1.Code != http.StatusOK {
		t.Fatalf("first refresh failed: %d %s", recRef1.Code, recRef1.Body.String())
	}
	// Replaying the rotated refresh token must fail 400 AND revoke the newly issued token in the same family
	recRef2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recRef2, httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refBody)))
	if recRef2.Code != http.StatusBadRequest {
		t.Fatalf("replayed refresh token must fail 400, got %d", recRef2.Code)
	}
	var refreshed map[string]any
	_ = json.Unmarshal(recRef1.Body.Bytes(), &refreshed)
	revokedAT := refreshed["access_token"].(string)
	reqUIRevoked := httptest.NewRequest(http.MethodGet, "/api/v1/oauth/userinfo", nil)
	reqUIRevoked.Header.Set("Authorization", "Bearer "+revokedAT)
	recUIRevoked := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUIRevoked, reqUIRevoked)
	if recUIRevoked.Code != http.StatusUnauthorized {
		t.Fatalf("access token from replayed refresh family must be revoked (401), got %d %s", recUIRevoked.Code, recUIRevoked.Body.String())
	}

	// Disable login_policy on inkplay -> userinfo with a fresh non-compromised token must return 403
	_ = st.CreateOAuthToken(context.Background(), store.OAuthToken{
		ID:               uuid.New(),
		UserID:           normalU.ID,
		AppID:            "inkplay",
		AccessTokenHash:  crypto.HashToken("cit_at_policy_check"),
		RefreshTokenHash: crypto.HashToken("cit_rt_policy_check"),
		Scopes:           []string{"profile"},
		ExpiresAt:        now.Add(time.Hour),
		RefreshExpiresAt: &refExp,
	})
	_, _ = st.UpdateAppPolicies(context.Background(), "inkplay", store.LoginPolicyDisabled, "")
	reqUI := httptest.NewRequest(http.MethodGet, "/api/v1/oauth/userinfo", nil)
	reqUI.Header.Set("Authorization", "Bearer cit_at_policy_check")
	recUI := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUI, reqUI)
	if recUI.Code != http.StatusForbidden {
		t.Fatalf("userinfo with disabled login_policy must return 403, got %d %s", recUI.Code, recUI.Body.String())
	}
	_, _ = st.UpdateAppPolicies(context.Background(), "inkplay", store.LoginPolicyOpen, "")

	// Oversized OAuth scope rejected
	reqBigScope := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code&client_id=cit_app_inkplay&redirect_uri="+url.QueryEscape("https://play.example.com/auth/callback")+"&code_challenge=abc123&code_challenge_method=S256&scope="+strings.Repeat("a", 300), nil)
	reqBigScope.AddCookie(userCookie)
	recBigScope := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBigScope, reqBigScope)
	if recBigScope.Code != http.StatusBadRequest {
		t.Fatalf("oversized scope must return 400, got %d", recBigScope.Code)
	}

	// 7. TOTP replay protection & Argon2id parameter bounds + CleanupExpired
	secret, _, _, _, err := authSvc.SetupTOTP(context.Background(), &normalU)
	if err != nil {
		t.Fatalf("setup totp: %v", err)
	}
	code, err := totp.GenerateCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("gen totp: %v", err)
	}
	if err := authSvc.EnableTOTP(context.Background(), normalU.ID, code); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	// Replaying the exact same TOTP code in VerifyTOTPDisableStepUp within the same window must fail
	if ok, _ := authSvc.VerifyTOTPDisableStepUp(context.Background(), &normalU, "ValidPass!234", code); ok {
		t.Fatalf("replayed TOTP code must be rejected within the same validity window")
	}
	if ok, err := crypto.VerifyPassword("ValidPass!234", "$argon2id$v=19$m=9999999,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); ok || err == nil {
		t.Fatalf("out-of-bounds Argon2id memory param must be rejected")
	}
	crypto.DummyVerifyPassword("nonexistent")

	// Register rejects unsafe admin_path & javascript redirect URI
	badPath := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{"app_id":"badpath","name":"BadPath","admin_path":"//evil.com/","upstream_url":"http://127.0.0.1:9999"}`))
	badPath.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recBadPath := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadPath, badPath)
	if recBadPath.Code != http.StatusBadRequest {
		t.Fatalf("register with //evil admin_path must return 400, got %d", recBadPath.Code)
	}
	badRedir := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{"app_id":"badredir","name":"BadRedir","upstream_url":"http://127.0.0.1:9999","oauth_redirect_uris":["javascript:alert(1)"]}`))
	badRedir.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	recBadRedir := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadRedir, badRedir)
	if recBadRedir.Code != http.StatusBadRequest {
		t.Fatalf("register with javascript: redirect_uri must return 400, got %d", recBadRedir.Code)
	}

	if err := st.CleanupExpired(context.Background(), time.Now().UTC().Add(48*time.Hour)); err != nil {
		t.Fatalf("cleanup expired failed: %v", err)
	}
}

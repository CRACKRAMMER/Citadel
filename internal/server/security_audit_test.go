package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
)

func TestSecurityAuditRemediationSuite(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	super := seedUser(t, st, "audit-super@example.com", "SuperPass!123", store.GlobalRoleSuperAdmin)
	super2 := seedUser(t, st, "audit-super2@example.com", "SuperPass!123", store.GlobalRoleSuperAdmin)
	admin := seedUser(t, st, "audit-admin@example.com", "AdminPass!123", store.GlobalRoleAdmin)
	user := seedUser(t, st, "audit-user@example.com", "UserPass!123", store.GlobalRoleUser)

	// 1. HTTPS session cookie uses __Host-citadel_sid and rejects duplicate session cookies.
	superCookie, superCSRF := loginCookieAndCSRF(t, srv, super.Email, "SuperPass!123")
	if superCookie.Name != auth.SecureSessionCookieName || !superCookie.Secure || superCookie.Path != "/" {
		t.Fatalf("expected __Host-citadel_sid Secure Path=/ cookie, got %+v", superCookie)
	}
	dupReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	dupReq.AddCookie(superCookie)
	dupReq.AddCookie(&http.Cookie{Name: auth.SecureSessionCookieName, Value: "cit_sid_tossed"})
	dupRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(dupRec, dupReq)
	var dupResp struct {
		Authenticated bool `json:"authenticated"`
	}
	_ = json.Unmarshal(dupRec.Body.Bytes(), &dupResp)
	if dupResp.Authenticated {
		t.Fatalf("duplicate session cookies must be rejected")
	}

	// 2. Cross-site login CSRF (text/plain and cross-origin Origin / Sec-Fetch-Site) rejected.
	csrfLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"audit-user@example.com","password":"UserPass!123"}`))
	csrfLogin.Header.Set("Content-Type", "text/plain")
	csrfRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csrfRec, csrfLogin)
	if csrfRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain login, got %d", csrfRec.Code)
	}
	crossOriginLogin := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"email":"audit-user@example.com","password":"UserPass!123"}`))
	crossOriginLogin.Header.Set("Content-Type", "application/json")
	crossOriginLogin.Header.Set("Origin", "https://evil.example.net")
	crossRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(crossRec, crossOriginLogin)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin login, got %d", crossRec.Code)
	}

	// 3. RBAC: regular admin cannot grant self allow_admin, grant allow_admin/admin:* to others,
	//    touch apps where they lack allow_admin, or modify global app policy/portal.
	adminCookie, adminCSRF := loginCookieAndCSRF(t, srv, admin.Email, "AdminPass!123")
	// Self-grant escalation blocked
	reqSelfGrant := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+admin.ID.String()+"/grants/inkbranch",
		strings.NewReader(`{"allow_login":true,"allow_admin":true,"app_role":"admin"}`))
	reqSelfGrant.AddCookie(adminCookie)
	reqSelfGrant.Header.Set("X-CSRF-Token", adminCSRF)
	recSelfGrant := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSelfGrant, reqSelfGrant)
	if recSelfGrant.Code != http.StatusForbidden {
		t.Fatalf("admin self-grant escalation must return 403, got %d %s", recSelfGrant.Code, recSelfGrant.Body.String())
	}
	// Granting user on app where admin has no allow_admin blocked
	reqUnownedApp := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+user.ID.String()+"/grants/inkbranch",
		strings.NewReader(`{"allow_login":true,"allow_admin":false,"app_role":"viewer"}`))
	reqUnownedApp.AddCookie(adminCookie)
	reqUnownedApp.Header.Set("X-CSRF-Token", adminCSRF)
	recUnownedApp := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUnownedApp, reqUnownedApp)
	if recUnownedApp.Code != http.StatusForbidden {
		t.Fatalf("admin without app allow_admin must get 403, got %d", recUnownedApp.Code)
	}
	// Even when admin holds allow_admin on inkbranch, they still cannot grant allow_admin or admin:*
	_, _ = st.UpsertUserAppGrant(context.Background(), store.UserAppGrant{
		UserID: admin.ID, AppID: "inkbranch", AllowLogin: true, AllowAdmin: true, AppRole: "editor",
	})
	reqEscAdmin := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+user.ID.String()+"/grants/inkbranch",
		strings.NewReader(`{"allow_login":true,"allow_admin":true,"app_role":"editor"}`))
	reqEscAdmin.AddCookie(adminCookie)
	reqEscAdmin.Header.Set("X-CSRF-Token", adminCSRF)
	recEscAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEscAdmin, reqEscAdmin)
	if recEscAdmin.Code != http.StatusForbidden {
		t.Fatalf("non-super_admin granting allow_admin must get 403, got %d", recEscAdmin.Code)
	}
	reqEscWildcard := httptest.NewRequest(http.MethodPut, "/api/v1/admin/users/"+user.ID.String()+"/grants/inkbranch",
		strings.NewReader(`{"allow_login":true,"allow_admin":false,"app_role":"viewer","custom_permissions":["admin:*"]}`))
	reqEscWildcard.AddCookie(adminCookie)
	reqEscWildcard.Header.Set("X-CSRF-Token", adminCSRF)
	recEscWildcard := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEscWildcard, reqEscWildcard)
	if recEscWildcard.Code != http.StatusForbidden {
		t.Fatalf("non-super_admin granting admin:* must get 403, got %d", recEscWildcard.Code)
	}
	// Global app policy & portal updates restricted to super_admin
	reqAdmPol := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/apps/inkbranch/policy", strings.NewReader(`{"registration_policy":"open"}`))
	reqAdmPol.AddCookie(adminCookie)
	reqAdmPol.Header.Set("X-CSRF-Token", adminCSRF)
	recAdmPol := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAdmPol, reqAdmPol)
	if recAdmPol.Code != http.StatusForbidden {
		t.Fatalf("non-super_admin updating app policy must get 403, got %d", recAdmPol.Code)
	}

	// 4. Demoting super_admin revokes admin grants, sessions, and PATs.
	_, _ = st.UpsertUserAppGrant(context.Background(), store.UserAppGrant{
		UserID: super2.ID, AppID: "inkbranch", AllowLogin: true, AllowAdmin: true, AppRole: "admin",
	})
	super2Cookie, _ := loginCookieAndCSRF(t, srv, super2.Email, "SuperPass!123")
	_ = st.CreatePAT(context.Background(), store.PersonalAccessToken{
		ID: uuid.New(), UserID: super2.ID, Name: "s2", TokenPrefix: "cit_pat_test",
		TokenHash: crypto.HashToken("cit_pat_super2_tok"), AllowedApps: []string{"inkbranch"}, Scopes: []string{"admin:*"},
	})
	reqDemote := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/users/"+super2.ID.String(), strings.NewReader(`{"global_role":"user"}`))
	reqDemote.AddCookie(superCookie)
	reqDemote.Header.Set("X-CSRF-Token", superCSRF)
	recDemote := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDemote, reqDemote)
	if recDemote.Code != http.StatusOK {
		t.Fatalf("demote super2 failed: %d %s", recDemote.Code, recDemote.Body.String())
	}
	gAfter, _ := st.GetUserAppGrant(context.Background(), super2.ID, "inkbranch")
	if gAfter == nil || gAfter.AllowAdmin || gAfter.AppRole == "admin" {
		t.Fatalf("demoted super_admin retained admin grant: %+v", gAfter)
	}
	patAfter, _ := st.GetPATByHash(context.Background(), crypto.HashToken("cit_pat_super2_tok"))
	if patAfter == nil || patAfter.RevokedAt == nil {
		t.Fatalf("demoted super_admin PAT must be revoked")
	}
	meDemoted := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meDemoted.AddCookie(super2Cookie)
	recMeDemoted := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recMeDemoted, meDemoted)
	var meDemotedResp struct{ Authenticated bool `json:"authenticated"` }
	_ = json.Unmarshal(recMeDemoted.Body.Bytes(), &meDemotedResp)
	if meDemotedResp.Authenticated {
		t.Fatalf("demoted super_admin session must be revoked")
	}

	// 5. Foreground OAuth cit_at_* cannot enter ForwardAuth admin console (?require_admin=1),
	//    and introspect returns active:false when login_policy is disabled.
	now := time.Now().UTC()
	_ = st.CreateOAuthToken(context.Background(), store.OAuthToken{
		ID: uuid.New(), UserID: super.ID, AppID: "inkbranch",
		AccessTokenHash: crypto.HashToken("cit_at_super_fg"), Scopes: []string{"profile", "email"},
		ExpiresAt: now.Add(time.Hour),
	})
	reqAtAdmin := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqAtAdmin.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	reqAtAdmin.Header.Set("Authorization", "Bearer cit_at_super_fg")
	recAtAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAtAdmin, reqAtAdmin)
	if recAtAdmin.Code != http.StatusForbidden {
		t.Fatalf("cit_at_* must be rejected (403) on require_admin=1, got %d", recAtAdmin.Code)
	}

	// Empty PAT scopes must fail closed in intersectScopes & ForwardAuth
	_ = st.CreatePAT(context.Background(), store.PersonalAccessToken{
		ID: uuid.New(), UserID: super.ID, Name: "empty-scope", TokenPrefix: "cit_pat_empty",
		TokenHash: crypto.HashToken("cit_pat_empty_scope"), AllowedApps: []string{"inkbranch"}, Scopes: []string{},
	})
	reqEmptyPAT := httptest.NewRequest(http.MethodGet, "/internal/v1/auth/verify?app_id=inkbranch&require_admin=1", nil)
	reqEmptyPAT.Header.Set("X-Citadel-Internal-Secret", cfg.InternalSecret)
	reqEmptyPAT.Header.Set("Authorization", "Bearer cit_pat_empty_scope")
	recEmptyPAT := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEmptyPAT, reqEmptyPAT)
	if recEmptyPAT.Code != http.StatusForbidden {
		t.Fatalf("PAT with empty scopes must fail closed (403), got %d", recEmptyPAT.Code)
	}

	// 6. OAuth authorize rejects admin:* scope; /oauth/token rejects sensitive query params.
	reqAdminScope := httptest.NewRequest(http.MethodGet,
		"/oauth/authorize?response_type=code&client_id=cit_app_inkplay&redirect_uri="+
			url.QueryEscape("https://play.example.com/auth/callback")+
			"&code_challenge=abc123&code_challenge_method=S256&scope="+url.QueryEscape("profile admin:*"), nil)
	reqAdminScope.AddCookie(superCookie)
	recAdminScope := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAdminScope, reqAdminScope)
	if recAdminScope.Code != http.StatusBadRequest {
		t.Fatalf("admin:* scope on /oauth/authorize must return 400, got %d", recAdminScope.Code)
	}
	reqQueryTok := httptest.NewRequest(http.MethodPost, "/oauth/token?refresh_token=cit_rt_leak", strings.NewReader(`{"grant_type":"refresh_token","client_id":"cit_app_inkplay"}`))
	recQueryTok := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recQueryTok, reqQueryTok)
	if recQueryTok.Code != http.StatusBadRequest {
		t.Fatalf("sensitive query param on /oauth/token must return 400, got %d", recQueryTok.Code)
	}

	// 7. GET /oauth/logout renders confirmation form instead of logging out via GET CSRF;
	//    POST /oauth/logout with CSRF logs out.
	userCookie, userCSRF := loginCookieAndCSRF(t, srv, user.Email, "UserPass!123")
	reqGetLogout := httptest.NewRequest(http.MethodGet, "/oauth/logout?rd=/login", nil)
	reqGetLogout.AddCookie(userCookie)
	recGetLogout := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recGetLogout, reqGetLogout)
	if recGetLogout.Code != http.StatusOK || !strings.Contains(recGetLogout.Body.String(), `<form method="POST" action="/oauth/logout"`) {
		t.Fatalf("GET /oauth/logout must render POST confirmation form, got %d", recGetLogout.Code)
	}
	// Session is STILL alive after GET /oauth/logout
	reqStillAlive := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	reqStillAlive.AddCookie(userCookie)
	recStillAlive := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStillAlive, reqStillAlive)
	var aliveResp struct{ Authenticated bool `json:"authenticated"` }
	_ = json.Unmarshal(recStillAlive.Body.Bytes(), &aliveResp)
	if !aliveResp.Authenticated {
		t.Fatalf("GET /oauth/logout must not terminate session (Logout CSRF)")
	}
	// POST /oauth/logout with valid CSRF terminates session
	logoutForm := url.Values{"csrf_token": {userCSRF}, "rd": {"/login"}}
	reqPostLogout := httptest.NewRequest(http.MethodPost, "/oauth/logout", strings.NewReader(logoutForm.Encode()))
	reqPostLogout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPostLogout.AddCookie(userCookie)
	recPostLogout := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPostLogout, reqPostLogout)
	if recPostLogout.Code != http.StatusFound {
		t.Fatalf("POST /oauth/logout with CSRF expected 302, got %d %s", recPostLogout.Code, recPostLogout.Body.String())
	}

	// 8. TOTP disable requires BOTH current password AND valid TOTP/recovery code.
	userCookie2, userCSRF2 := loginCookieAndCSRF(t, srv, user.Email, "UserPass!123")
	secret, _, _, recCodes, err := srv.auth.SetupTOTP(context.Background(), &user)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(secret, time.Now().UTC())
	if err := srv.auth.EnableTOTP(context.Background(), user.ID, code); err != nil {
		t.Fatal(err)
	}
	// Password alone -> 401
	reqPwdOnly := httptest.NewRequest(http.MethodPost, "/api/v1/security/totp/disable", strings.NewReader(`{"password":"UserPass!123","code":""}`))
	reqPwdOnly.AddCookie(userCookie2)
	reqPwdOnly.Header.Set("X-CSRF-Token", userCSRF2)
	recPwdOnly := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recPwdOnly, reqPwdOnly)
	if recPwdOnly.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP disable with password only must return 401, got %d", recPwdOnly.Code)
	}
	// Recovery code alone (wrong password) -> 401
	reqCodeOnly := httptest.NewRequest(http.MethodPost, "/api/v1/security/totp/disable", strings.NewReader(`{"password":"wrong","code":"`+recCodes[0]+`"}`))
	reqCodeOnly.AddCookie(userCookie2)
	reqCodeOnly.Header.Set("X-CSRF-Token", userCSRF2)
	recCodeOnly := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCodeOnly, reqCodeOnly)
	if recCodeOnly.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP disable with code only must return 401, got %d", recCodeOnly.Code)
	}
	// Both password + recovery code -> 200
	reqBoth := httptest.NewRequest(http.MethodPost, "/api/v1/security/totp/disable", strings.NewReader(`{"password":"UserPass!123","code":"`+recCodes[0]+`"}`))
	reqBoth.AddCookie(userCookie2)
	reqBoth.Header.Set("X-CSRF-Token", userCSRF2)
	recBoth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBoth, reqBoth)
	if recBoth.Code != http.StatusOK {
		t.Fatalf("TOTP disable with password + recovery code expected 200, got %d %s", recBoth.Code, recBoth.Body.String())
	}

	// 9. Standalone registration blocked by default & /./oauth/authorize normalized.
	regSrv, _, _, _, _ := newRegTestServer(t, 60)
	recStandalone := httptest.NewRecorder()
	regSrv.Handler().ServeHTTP(recStandalone, httptest.NewRequest(http.MethodGet, "/api/v1/auth/register/context", nil))
	var standaloneCtx struct{ Allowed bool `json:"allowed"` }
	_ = json.Unmarshal(recStandalone.Body.Bytes(), &standaloneCtx)
	if standaloneCtx.Allowed {
		t.Fatalf("standalone registration without open app must be blocked by default")
	}
	recDotPath := httptest.NewRecorder()
	regSrv.Handler().ServeHTTP(recDotPath, httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/register/context?rd="+url.QueryEscape("/./oauth/authorize?client_id=cit_app_inkbranch"), nil))
	var dotCtx struct{ Allowed bool `json:"allowed"` }
	_ = json.Unmarshal(recDotPath.Body.Bytes(), &dotCtx)
	if dotCtx.Allowed {
		t.Fatalf("/./oauth/authorize for disabled-registration app must be denied")
	}

	// 10. Password reset uniform cooldown prevents enumeration.
	reqPR1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password-reset/send-code",
		strings.NewReader(`{"email":"nobody-enum@example.com","turnstile_token":"ok"}`))
	reqPR1.Header.Set("Content-Type", "application/json")
	reqPR1.RemoteAddr = "198.51.100.77:1234"
	recPR1 := httptest.NewRecorder()
	regSrv.Handler().ServeHTTP(recPR1, reqPR1)
	if recPR1.Code != http.StatusOK {
		t.Fatalf("first unknown email reset expected 200, got %d", recPR1.Code)
	}
	reqPR2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password-reset/send-code",
		strings.NewReader(`{"email":"nobody-enum@example.com","turnstile_token":"ok"}`))
	reqPR2.Header.Set("Content-Type", "application/json")
	reqPR2.RemoteAddr = "198.51.100.77:1234"
	recPR2 := httptest.NewRecorder()
	regSrv.Handler().ServeHTTP(recPR2, reqPR2)
	if recPR2.Code != http.StatusTooManyRequests {
		t.Fatalf("immediate repeat unknown email reset must return 429 cooldown just like real user, got %d", recPR2.Code)
	}

	// 11. /assets/ directory listing returns 404 without immutable cache header.
	mockFS := fstest.MapFS{
		"dist/index.html":       {Data: []byte("<!doctype html><html><body>ok</body></html>")},
		"dist/assets/app.js":    {Data: []byte("console.log(1)")},
	}
	assetSrv := New(cfg, st, auth.NewService(cfg, st), mockFS)
	recAssetDir := httptest.NewRecorder()
	assetSrv.Handler().ServeHTTP(recAssetDir, httptest.NewRequest(http.MethodGet, "/assets/", nil))
	if recAssetDir.Code != http.StatusNotFound || strings.Contains(recAssetDir.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("/assets/ dir must return 404 without immutable header, got %d cc=%q", recAssetDir.Code, recAssetDir.Header().Get("Cache-Control"))
	}
	recAssetFile := httptest.NewRecorder()
	assetSrv.Handler().ServeHTTP(recAssetFile, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if recAssetFile.Code != http.StatusOK || !strings.Contains(recAssetFile.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("/assets/app.js expected 200 immutable, got %d cc=%q", recAssetFile.Code, recAssetFile.Header().Get("Cache-Control"))
	}
}

func TestNewAppDefaultPolicies(t *testing.T) {
	srv, st, cfg := newTestServer(t)
	super := seedUser(t, st, "super-defaults@example.com", "SuperPass!123", store.GlobalRoleSuperAdmin)
	subAdmin := seedUser(t, st, "sub-defaults@example.com", "SubPass!123", store.GlobalRoleAdmin)

	superCookie, superCSRF := loginCookieAndCSRF(t, srv, super.Email, "SuperPass!123")
	subCookie, subCSRF := loginCookieAndCSRF(t, srv, subAdmin.Email, "SubPass!123")

	// 1. Brand-new app self-reporting open/open must be overridden by Citadel defaults (grant_required / disabled)
	regFirst := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{
		"app_id":"freshapp",
		"name":"Fresh App",
		"upstream_url":"http://127.0.0.1:9101",
		"login_policy":"open",
		"registration_policy":"open"
	}`))
	regFirst.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, regFirst)
	if rec.Code != http.StatusOK {
		t.Fatalf("register freshapp: %d %s", rec.Code, rec.Body.String())
	}
	var regResp struct {
		LoginPolicy        string `json:"login_policy"`
		RegistrationPolicy string `json:"registration_policy"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("decode register resp: %v", err)
	}
	if regResp.LoginPolicy != store.LoginPolicyGrantRequired || regResp.RegistrationPolicy != store.RegistrationPolicyDisabled {
		t.Fatalf("expected defaults grant_required/disabled, got %+v", regResp)
	}

	// 2. Non-super_admin can read defaults (can_edit=false) but cannot modify them (403)
	getSub := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/app-defaults", nil)
	getSub.AddCookie(subCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, getSub)
	if rec.Code != http.StatusOK {
		t.Fatalf("sub-admin GET app-defaults expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"can_edit":false`) {
		t.Fatalf("expected can_edit:false for sub-admin, got %s", rec.Body.String())
	}

	putSub := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/app-defaults", strings.NewReader(`{"default_login_policy":"open","default_registration_policy":"open"}`))
	putSub.Header.Set("Content-Type", "application/json")
	putSub.Header.Set("X-CSRF-Token", subCSRF)
	putSub.AddCookie(subCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, putSub)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sub-admin PUT app-defaults expected 403, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. super_admin updates defaults -> affects only NEW apps, never existing apps
	putSuper := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/app-defaults", strings.NewReader(`{"default_login_policy":"open","default_registration_policy":"open"}`))
	putSuper.Header.Set("Content-Type", "application/json")
	putSuper.Header.Set("X-CSRF-Token", superCSRF)
	putSuper.AddCookie(superCookie)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, putSuper)
	if rec.Code != http.StatusOK {
		t.Fatalf("super_admin PUT app-defaults expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// Existing app freshapp must keep its existing grant_required/disabled even after re-registering
	reReg := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{
		"app_id":"freshapp",
		"name":"Fresh App v2",
		"upstream_url":"http://127.0.0.1:9101",
		"login_policy":"open",
		"registration_policy":"open"
	}`))
	reReg.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, reReg)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-register freshapp: %d %s", rec.Code, rec.Body.String())
	}
	existingApp, _ := st.GetAppByID(context.Background(), "freshapp")
	if existingApp.LoginPolicy != store.LoginPolicyGrantRequired || existingApp.RegistrationPolicy != store.RegistrationPolicyDisabled {
		t.Fatalf("existing app policies should not change when defaults change, got login=%s reg=%s", existingApp.LoginPolicy, existingApp.RegistrationPolicy)
	}

	// Brand-new app secondapp gets the updated DB defaults (open/open) even if it self-reports disabled
	regSecond := httptest.NewRequest(http.MethodPost, "/internal/v1/apps/register", strings.NewReader(`{
		"app_id":"secondapp",
		"name":"Second App",
		"upstream_url":"http://127.0.0.1:9102",
		"login_policy":"disabled",
		"registration_policy":"disabled"
	}`))
	regSecond.Header.Set("Authorization", "Bearer "+cfg.InternalSecret)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, regSecond)
	if rec.Code != http.StatusOK {
		t.Fatalf("register secondapp: %d %s", rec.Code, rec.Body.String())
	}
	secondApp, _ := st.GetAppByID(context.Background(), "secondapp")
	if secondApp.LoginPolicy != store.LoginPolicyOpen || secondApp.RegistrationPolicy != store.RegistrationPolicyOpen {
		t.Fatalf("expected secondapp to inherit DB defaults open/open, got login=%s reg=%s", secondApp.LoginPolicy, secondApp.RegistrationPolicy)
	}
}

package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// MemoryStore is a concurrency-safe in-memory implementation of Store for unit and integration testing.
type MemoryStore struct {
	mu          sync.RWMutex
	users       map[uuid.UUID]User
	sessions    map[uuid.UUID]Session
	totp        map[uuid.UUID]TOTPRecord
	passkeys    map[uuid.UUID]PasskeyRecord
	apps        map[string]App
	grants      map[string]UserAppGrant
	oauthCodes  map[string]OAuthCode
	oauthTokens map[uuid.UUID]OAuthToken
	pats        map[uuid.UUID]PersonalAccessToken
	settings    map[string]string
	emailCodes  []EmailVerificationCode
	audits      []AuditLog
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:       make(map[uuid.UUID]User),
		sessions:    make(map[uuid.UUID]Session),
		totp:        make(map[uuid.UUID]TOTPRecord),
		passkeys:    make(map[uuid.UUID]PasskeyRecord),
		apps:        make(map[string]App),
		grants:      make(map[string]UserAppGrant),
		oauthCodes:  make(map[string]OAuthCode),
		oauthTokens: make(map[uuid.UUID]OAuthToken),
		pats:        make(map[uuid.UUID]PersonalAccessToken),
		settings:    make(map[string]string),
	}
}

func grantKey(userID uuid.UUID, appID string) string {
	return userID.String() + "|" + appID
}

func (m *MemoryStore) Ping(context.Context) error { return nil }

func (m *MemoryStore) CreateUser(_ context.Context, u User) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	if u.GlobalRole == "" {
		u.GlobalRole = GlobalRoleUser
	}
	for _, existing := range m.users {
		if strings.EqualFold(existing.Email, u.Email) || existing.ID == u.ID {
			return User{}, ErrConflict
		}
	}
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}
	m.users[u.ID] = u
	return u, nil
}

func (m *MemoryStore) UpsertMigratedUser(_ context.Context, u User, forceUpdate bool) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u.ID == uuid.Nil {
		u.ID = uuid.New()
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	if u.UpdatedAt.IsZero() {
		u.UpdatedAt = now
	}
	for id, existing := range m.users {
		if id != u.ID && strings.EqualFold(existing.Email, u.Email) {
			return User{}, ErrConflict
		}
	}
	if existing, ok := m.users[u.ID]; ok {
		if !forceUpdate {
			return existing, nil
		}
		u.CreatedAt = existing.CreatedAt
	}
	m.users[u.ID] = u
	return u, nil
}

func (m *MemoryStore) GetUserByID(_ context.Context, id uuid.UUID) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	cp := u
	return &cp, nil
}

func (m *MemoryStore) GetUserByEmail(_ context.Context, email string) (*User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	email = strings.ToLower(strings.TrimSpace(email))
	for _, u := range m.users {
		if strings.ToLower(u.Email) == email {
			cp := u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ListUsers(_ context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) ListSuperAdmins(_ context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []User
	for _, u := range m.users {
		if u.GlobalRole == GlobalRoleSuperAdmin {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) CountSuperAdmins(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, u := range m.users {
		if u.GlobalRole == GlobalRoleSuperAdmin {
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) UpdateUserAdmin(_ context.Context, id uuid.UUID, name, globalRole string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	u.Name = name
	u.GlobalRole = globalRole
	u.Disabled = disabled
	u.UpdatedAt = time.Now().UTC()
	m.users[id] = u
	return nil
}

func (m *MemoryStore) UpdateUserPassword(_ context.Context, id uuid.UUID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = passwordHash
	u.UpdatedAt = time.Now().UTC()
	m.users[id] = u
	return nil
}

func (m *MemoryStore) UpdateUserPasswordIfResetEligible(_ context.Context, id uuid.UUID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok || u.Disabled || u.GlobalRole != GlobalRoleUser {
		return ErrResetNotEligible
	}
	u.PasswordHash = passwordHash
	u.UpdatedAt = time.Now().UTC()
	m.users[id] = u
	return nil
}

func (m *MemoryStore) CreateSession(_ context.Context, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.ID == uuid.Nil {
		s.ID = uuid.New()
	}
	now := time.Now().UTC()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = now
	}
	if s.LastSeenAt.IsZero() {
		s.LastSeenAt = now
	}
	m.sessions[s.ID] = s
	return nil
}

func (m *MemoryStore) GetSessionByTokenHash(_ context.Context, tokenHash string) (*Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, s := range m.sessions {
		if s.TokenHash == tokenHash {
			cp := s
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) TouchSession(_ context.Context, id uuid.UUID, seenAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		s.LastSeenAt = seenAt.UTC()
		m.sessions[id] = s
	}
	return nil
}

func (m *MemoryStore) MarkSessionMFAVerified(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		s.MFAVerified = true
		m.sessions[id] = s
	}
	return nil
}

func (m *MemoryStore) ListSessionsByUser(_ context.Context, userID uuid.UUID) ([]Session, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now().UTC()
	var out []Session
	for _, s := range m.sessions {
		if s.UserID == userID && s.ExpiresAt.After(now) {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeenAt.After(out[j].LastSeenAt) })
	return out, nil
}

func (m *MemoryStore) DeleteSession(_ context.Context, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, id)
	return nil
}

func (m *MemoryStore) DeleteSessionByIDForUser(_ context.Context, id, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || s.UserID != userID {
		return ErrNotFound
	}
	delete(m.sessions, id)
	return nil
}

func (m *MemoryStore) DeleteOtherSessionsForUser(_ context.Context, userID, keepSessionID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.UserID == userID && id != keepSessionID {
			delete(m.sessions, id)
		}
	}
	return nil
}

func (m *MemoryStore) DeleteSessionsByUser(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.UserID == userID {
			delete(m.sessions, id)
		}
	}
	return nil
}

func (m *MemoryStore) GetTOTP(_ context.Context, userID uuid.UUID) (*TOTPRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.totp[userID]
	if !ok {
		return nil, nil
	}
	cp := rec
	cp.EncryptedSecret = append([]byte(nil), rec.EncryptedSecret...)
	cp.RecoveryCodeHashes = append([]string(nil), rec.RecoveryCodeHashes...)
	return &cp, nil
}

func (m *MemoryStore) UpsertTOTP(_ context.Context, rec TOTPRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := rec
	cp.EncryptedSecret = append([]byte(nil), rec.EncryptedSecret...)
	cp.RecoveryCodeHashes = append([]string(nil), rec.RecoveryCodeHashes...)
	m.totp[rec.UserID] = cp
	return nil
}

func (m *MemoryStore) UpsertPendingTOTP(_ context.Context, rec TOTPRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.totp[rec.UserID]; ok && existing.Enabled {
		return ErrTOTPAlreadyEnabled
	}
	cp := rec
	cp.Enabled = false
	cp.VerifiedAt = nil
	cp.LastUsedStep = 0
	cp.EncryptedSecret = append([]byte(nil), rec.EncryptedSecret...)
	cp.RecoveryCodeHashes = append([]string(nil), rec.RecoveryCodeHashes...)
	m.totp[rec.UserID] = cp
	return nil
}

func (m *MemoryStore) AdvanceTOTPStep(_ context.Context, userID uuid.UUID, step int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.totp[userID]
	if !ok || !rec.Enabled || step <= rec.LastUsedStep {
		return false, nil
	}
	rec.LastUsedStep = step
	m.totp[userID] = rec
	return true, nil
}

func (m *MemoryStore) ConsumeRecoveryCode(_ context.Context, userID uuid.UUID, codeHash string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.totp[userID]
	if !ok || !rec.Enabled {
		return false, nil
	}
	idx := -1
	for i, h := range rec.RecoveryCodeHashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(codeHash)) == 1 && idx == -1 {
			idx = i
		}
	}
	if idx < 0 {
		return false, nil
	}
	remaining := make([]string, 0, len(rec.RecoveryCodeHashes)-1)
	remaining = append(remaining, rec.RecoveryCodeHashes[:idx]...)
	remaining = append(remaining, rec.RecoveryCodeHashes[idx+1:]...)
	rec.RecoveryCodeHashes = remaining
	m.totp[userID] = rec
	return true, nil
}

func (m *MemoryStore) DeleteTOTP(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.totp, userID)
	return nil
}

func (m *MemoryStore) ListEnabledTOTPUsers(_ context.Context) (map[uuid.UUID]bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[uuid.UUID]bool)
	for uid, rec := range m.totp {
		if rec.Enabled {
			out[uid] = true
		}
	}
	return out, nil
}

func (m *MemoryStore) CreatePasskey(_ context.Context, rec PasskeyRecord) error {
	return m.CreatePasskeyWithLimit(context.Background(), rec, 0)
}

func (m *MemoryStore) CreatePasskeyWithLimit(_ context.Context, rec PasskeyRecord, maxPerUser int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	userCount := 0
	for _, existing := range m.passkeys {
		if string(existing.CredentialID) == string(rec.CredentialID) {
			return ErrConflict
		}
		if existing.UserID == rec.UserID {
			userCount++
		}
	}
	if maxPerUser > 0 && userCount >= maxPerUser {
		return ErrLimitReached
	}
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	cp := rec
	cp.CredentialID = append([]byte(nil), rec.CredentialID...)
	cp.CredentialJSON = append([]byte(nil), rec.CredentialJSON...)
	m.passkeys[cp.ID] = cp
	return nil
}

func (m *MemoryStore) ListPasskeys(_ context.Context, userID uuid.UUID) ([]PasskeyRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []PasskeyRecord
	for _, rec := range m.passkeys {
		if rec.UserID == userID {
			cp := rec
			cp.CredentialID = append([]byte(nil), rec.CredentialID...)
			cp.CredentialJSON = append([]byte(nil), rec.CredentialJSON...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) GetUserIDByCredentialID(_ context.Context, credID []byte) (*uuid.UUID, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, rec := range m.passkeys {
		if string(rec.CredentialID) == string(credID) {
			uid := rec.UserID
			return &uid, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) UpdatePasskeySignCount(_ context.Context, credID []byte, signCount uint32, usedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := usedAt.UTC()
	for id, rec := range m.passkeys {
		if string(rec.CredentialID) == string(credID) {
			rec.SignCount = signCount
			rec.LastUsedAt = &t
			m.passkeys[id] = rec
		}
	}
	return nil
}

func (m *MemoryStore) UpdatePasskeyAfterLogin(_ context.Context, credID, credJSON []byte, signCount uint32, usedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := usedAt.UTC()
	for id, rec := range m.passkeys {
		if string(rec.CredentialID) == string(credID) {
			rec.CredentialJSON = append([]byte(nil), credJSON...)
			rec.SignCount = signCount
			rec.LastUsedAt = &t
			m.passkeys[id] = rec
		}
	}
	return nil
}

func (m *MemoryStore) DeletePasskey(_ context.Context, id, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.passkeys[id]
	if !ok || rec.UserID != userID {
		return ErrNotFound
	}
	delete(m.passkeys, id)
	return nil
}

func (m *MemoryStore) CountPasskeysByUser(_ context.Context) (map[uuid.UUID]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[uuid.UUID]int)
	for _, rec := range m.passkeys {
		out[rec.UserID]++
	}
	return out, nil
}

func cloneApp(a App) App {
	cp := a
	if a.PublicVisible != nil {
		v := *a.PublicVisible
		cp.PublicVisible = &v
	} else {
		v := true
		cp.PublicVisible = &v
	}
	cp.OAuthRedirectURIs = append([]string(nil), a.OAuthRedirectURIs...)
	cp.DefinedRoles = make([]AppRoleDefinition, len(a.DefinedRoles))
	for i, r := range a.DefinedRoles {
		r.Permissions = append([]string(nil), r.Permissions...)
		cp.DefinedRoles[i] = r
	}
	return cp
}

func (m *MemoryStore) RegisterApp(_ context.Context, app App, preserveExistingPolicy bool) (App, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if app.OAuthClientID == "" {
		app.OAuthClientID = "cit_app_" + app.AppID
	}
	if app.LoginPolicy == "" {
		app.LoginPolicy = LoginPolicyOpen
	}
	if app.RegistrationPolicy == "" {
		app.RegistrationPolicy = RegistrationPolicyDisabled
	}
	if app.OAuthRedirectURIs == nil {
		app.OAuthRedirectURIs = []string{}
	}
	if app.DefinedRoles == nil {
		app.DefinedRoles = []AppRoleDefinition{}
	}
	pubVis := app.IsPublicVisible()
	app.PublicVisible = &pubVis
	app.PublicMeta = SanitizeAppPublicMeta(app.PublicMeta)

	existing, exists := m.apps[app.AppID]
	if exists {
		if preserveExistingPolicy {
			app.LoginPolicy = existing.LoginPolicy
			if existing.RegistrationPolicy != "" {
				app.RegistrationPolicy = existing.RegistrationPolicy
			}
			exVis := existing.IsPublicVisible()
			app.PublicVisible = &exVis
			app.PublicSortOrder = existing.PublicSortOrder
			if !existing.PublicMeta.IsEmpty() {
				app.PublicMeta = existing.PublicMeta
			}
		}
		app.OAuthClientID = existing.OAuthClientID
		app.CreatedAt = existing.CreatedAt
	} else {
		app.CreatedAt = now
	}
	app.LastRegisteredAt = &now
	app.UpdatedAt = now
	m.apps[app.AppID] = cloneApp(app)
	return cloneApp(app), nil
}

func (m *MemoryStore) GetAppByID(_ context.Context, appID string) (*App, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.apps[appID]
	if !ok {
		return nil, nil
	}
	cp := cloneApp(a)
	return &cp, nil
}

func (m *MemoryStore) GetAppByOAuthClientID(_ context.Context, clientID string) (*App, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.apps {
		if a.OAuthClientID == clientID {
			cp := cloneApp(a)
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ListApps(_ context.Context) ([]App, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]App, 0, len(m.apps))
	for _, a := range m.apps {
		out = append(out, cloneApp(a))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PublicSortOrder != out[j].PublicSortOrder {
			return out[i].PublicSortOrder < out[j].PublicSortOrder
		}
		return out[i].AppID < out[j].AppID
	})
	return out, nil
}

func (m *MemoryStore) CountApps(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.apps), nil
}

func (m *MemoryStore) UpdateAppLoginPolicy(ctx context.Context, appID, loginPolicy string) (*App, error) {
	return m.UpdateAppPolicies(ctx, appID, loginPolicy, "")
}

func (m *MemoryStore) UpdateAppPolicies(_ context.Context, appID, loginPolicy, registrationPolicy string) (*App, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.apps[appID]
	if !ok {
		return nil, ErrNotFound
	}
	if loginPolicy != "" {
		a.LoginPolicy = loginPolicy
	}
	if registrationPolicy != "" {
		a.RegistrationPolicy = registrationPolicy
	}
	a.UpdatedAt = time.Now().UTC()
	m.apps[appID] = a
	cp := cloneApp(a)
	return &cp, nil
}

func (m *MemoryStore) UpdateAppPortalMeta(_ context.Context, appID string, publicVisible bool, sortOrder int, meta AppPublicMeta) (*App, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.apps[appID]
	if !ok {
		return nil, ErrNotFound
	}
	v := publicVisible
	a.PublicVisible = &v
	a.PublicSortOrder = sortOrder
	a.PublicMeta = SanitizeAppPublicMeta(meta)
	a.UpdatedAt = time.Now().UTC()
	m.apps[appID] = a
	cp := cloneApp(a)
	return &cp, nil
}

func cloneGrant(g UserAppGrant) UserAppGrant {
	cp := g
	cp.CustomPermissions = append([]string(nil), g.CustomPermissions...)
	return cp
}

func (m *MemoryStore) GetUserAppGrant(_ context.Context, userID uuid.UUID, appID string) (*UserAppGrant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.grants[grantKey(userID, appID)]
	if !ok {
		return nil, nil
	}
	cp := cloneGrant(g)
	return &cp, nil
}

func (m *MemoryStore) ListAllUserAppGrants(_ context.Context) ([]UserAppGrant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]UserAppGrant, 0, len(m.grants))
	for _, g := range m.grants {
		out = append(out, cloneGrant(g))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return out, nil
}

func (m *MemoryStore) ListUserAppGrantsByUser(_ context.Context, userID uuid.UUID) ([]UserAppGrant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []UserAppGrant
	for _, g := range m.grants {
		if g.UserID == userID {
			out = append(out, cloneGrant(g))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return out, nil
}

func (m *MemoryStore) UpsertUserAppGrant(_ context.Context, grant UserAppGrant) (UserAppGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if grant.CustomPermissions == nil {
		grant.CustomPermissions = []string{}
	}
	if grant.AppRole == "" {
		grant.AppRole = "viewer"
	}
	grant.UpdatedAt = time.Now().UTC()
	m.grants[grantKey(grant.UserID, grant.AppID)] = cloneGrant(grant)
	return cloneGrant(grant), nil
}

func (m *MemoryStore) EnsureUserAppGrantIfAbsent(_ context.Context, grant UserAppGrant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := grantKey(grant.UserID, grant.AppID)
	if _, exists := m.grants[k]; exists {
		return nil
	}
	if grant.CustomPermissions == nil {
		grant.CustomPermissions = []string{}
	}
	grant.UpdatedAt = time.Now().UTC()
	m.grants[k] = cloneGrant(grant)
	return nil
}

func (m *MemoryStore) RevokeAdminGrantsByUser(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for k, g := range m.grants {
		if g.UserID != userID {
			continue
		}
		hasAdminPerm := false
		for _, p := range g.CustomPermissions {
			if p == "admin:*" {
				hasAdminPerm = true
				break
			}
		}
		if g.AllowAdmin || g.AppRole == "admin" || hasAdminPerm {
			g.AllowAdmin = false
			if g.AppRole == "admin" {
				g.AppRole = "viewer"
			}
			g.CustomPermissions = []string{}
			g.UpdatedAt = now
			m.grants[k] = g
		}
	}
	return nil
}

func (m *MemoryStore) CreateOAuthCode(_ context.Context, code OAuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.oauthCodes[code.CodeHash] = code
	return nil
}

func (m *MemoryStore) ConsumeOAuthCode(_ context.Context, codeHash string, now time.Time) (*OAuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.oauthCodes[codeHash]
	if !ok || c.UsedAt != nil || !c.ExpiresAt.After(now) {
		return nil, nil
	}
	t := now.UTC()
	c.UsedAt = &t
	m.oauthCodes[codeHash] = c
	cp := c
	return &cp, nil
}

func (m *MemoryStore) DeleteOAuthCodesByUser(_ context.Context, userID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, c := range m.oauthCodes {
		if c.UserID == userID {
			delete(m.oauthCodes, k)
		}
	}
	return nil
}

func (m *MemoryStore) CreateOAuthToken(_ context.Context, tok OAuthToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok.ID == uuid.Nil {
		tok.ID = uuid.New()
	}
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	cp := tok
	cp.Scopes = append([]string(nil), tok.Scopes...)
	m.oauthTokens[cp.ID] = cp
	return nil
}

func (m *MemoryStore) GetOAuthTokenByAccessHash(_ context.Context, hash string) (*OAuthToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.oauthTokens {
		if t.AccessTokenHash == hash {
			cp := t
			cp.Scopes = append([]string(nil), t.Scopes...)
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) GetOAuthTokenByRefreshHash(_ context.Context, hash string) (*OAuthToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.oauthTokens {
		if t.RefreshTokenHash == hash {
			cp := t
			cp.Scopes = append([]string(nil), t.Scopes...)
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) ConsumeOAuthRefreshToken(_ context.Context, refreshHash, appID string, now time.Time) (*OAuthToken, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, t := range m.oauthTokens {
		if t.RefreshTokenHash != refreshHash || t.AppID != appID {
			continue
		}
		if t.RevokedAt != nil {
			// Reuse detected: revoke entire family (or user+app active tokens).
			for oid, ot := range m.oauthTokens {
				if ot.RevokedAt != nil {
					continue
				}
				if t.FamilyID != nil && ot.FamilyID != nil && *ot.FamilyID == *t.FamilyID {
					r := now
					ot.RevokedAt = &r
					m.oauthTokens[oid] = ot
				} else if t.FamilyID == nil && ot.UserID == t.UserID && ot.AppID == t.AppID {
					r := now
					ot.RevokedAt = &r
					m.oauthTokens[oid] = ot
				}
			}
			cp := t
			cp.Scopes = append([]string(nil), t.Scopes...)
			return &cp, ErrRefreshTokenReused
		}
		if (t.RefreshExpiresAt != nil && !t.RefreshExpiresAt.After(now)) ||
			(t.FamilyExpiresAt != nil && !t.FamilyExpiresAt.After(now)) {
			return nil, nil
		}
		r := now
		t.RevokedAt = &r
		m.oauthTokens[id] = t
		cp := t
		cp.Scopes = append([]string(nil), t.Scopes...)
		return &cp, nil
	}
	return nil, nil
}

func (m *MemoryStore) RevokeOAuthToken(_ context.Context, id uuid.UUID, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.oauthTokens[id]; ok {
		r := revokedAt.UTC()
		t.RevokedAt = &r
		m.oauthTokens[id] = t
	}
	return nil
}

func (m *MemoryStore) RevokeOAuthTokensByUser(_ context.Context, userID uuid.UUID, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := revokedAt.UTC()
	for id, t := range m.oauthTokens {
		if t.UserID == userID && t.RevokedAt == nil {
			t.RevokedAt = &r
			m.oauthTokens[id] = t
		}
	}
	return nil
}

func (m *MemoryStore) CleanupExpired(_ context.Context, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	cutoffDay := now.Add(-24 * time.Hour)
	cutoffWeek := now.Add(-7 * 24 * time.Hour)
	cutoffMonth := now.Add(-30 * 24 * time.Hour)
	cutoffAudit := now.Add(-180 * 24 * time.Hour)

	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.ExpiresAt.Before(now) {
			delete(m.sessions, id)
		}
	}
	for k, c := range m.oauthCodes {
		if c.ExpiresAt.Before(cutoffDay) {
			delete(m.oauthCodes, k)
		}
	}
	for id, t := range m.oauthTokens {
		if (t.RevokedAt != nil && t.RevokedAt.Before(cutoffWeek)) ||
			(t.RefreshExpiresAt != nil && t.RefreshExpiresAt.Before(cutoffWeek)) ||
			(t.RefreshExpiresAt == nil && t.ExpiresAt.Before(cutoffWeek)) {
			delete(m.oauthTokens, id)
		}
	}
	keptCodes := m.emailCodes[:0]
	for _, ec := range m.emailCodes {
		if !ec.ExpiresAt.Before(cutoffDay) {
			keptCodes = append(keptCodes, ec)
		}
	}
	m.emailCodes = keptCodes
	for id, pat := range m.pats {
		if (pat.RevokedAt != nil && pat.RevokedAt.Before(cutoffMonth)) ||
			(pat.ExpiresAt != nil && pat.ExpiresAt.Before(cutoffMonth)) {
			delete(m.pats, id)
		}
	}
	keptAudits := m.audits[:0]
	for _, a := range m.audits {
		if !a.CreatedAt.Before(cutoffAudit) {
			keptAudits = append(keptAudits, a)
		}
	}
	m.audits = keptAudits
	return nil
}

func (m *MemoryStore) CreatePAT(_ context.Context, pat PersonalAccessToken) error {
	return m.CreatePATWithLimit(context.Background(), pat, 0)
}

func (m *MemoryStore) CreatePATWithLimit(_ context.Context, pat PersonalAccessToken, maxActive int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	if maxActive > 0 {
		active := 0
		for _, existing := range m.pats {
			if existing.UserID == pat.UserID && existing.RevokedAt == nil && (existing.ExpiresAt == nil || existing.ExpiresAt.After(now)) {
				active++
			}
		}
		if active >= maxActive {
			return ErrLimitReached
		}
	}
	if pat.ID == uuid.Nil {
		pat.ID = uuid.New()
	}
	if pat.CreatedAt.IsZero() {
		pat.CreatedAt = now
	}
	cp := pat
	cp.AllowedApps = append([]string(nil), pat.AllowedApps...)
	cp.Scopes = append([]string(nil), pat.Scopes...)
	m.pats[cp.ID] = cp
	return nil
}

func (m *MemoryStore) GetPATByHash(_ context.Context, hash string) (*PersonalAccessToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, pat := range m.pats {
		if pat.TokenHash == hash {
			cp := pat
			cp.AllowedApps = append([]string(nil), pat.AllowedApps...)
			cp.Scopes = append([]string(nil), pat.Scopes...)
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryStore) TouchPAT(_ context.Context, id uuid.UUID, usedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pat, ok := m.pats[id]; ok {
		t := usedAt.UTC()
		pat.LastUsedAt = &t
		m.pats[id] = pat
	}
	return nil
}

func (m *MemoryStore) ListPATsByUser(_ context.Context, userID uuid.UUID) ([]PersonalAccessToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []PersonalAccessToken
	for _, pat := range m.pats {
		if pat.UserID == userID {
			cp := pat
			cp.AllowedApps = append([]string(nil), pat.AllowedApps...)
			cp.Scopes = append([]string(nil), pat.Scopes...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) RevokePAT(_ context.Context, id, userID uuid.UUID, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	pat, ok := m.pats[id]
	if !ok || pat.UserID != userID {
		return ErrNotFound
	}
	if pat.RevokedAt == nil {
		r := revokedAt.UTC()
		pat.RevokedAt = &r
		m.pats[id] = pat
	}
	return nil
}

func (m *MemoryStore) RevokePATsByUser(_ context.Context, userID uuid.UUID, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := revokedAt.UTC()
	for id, pat := range m.pats {
		if pat.UserID == userID && pat.RevokedAt == nil {
			pat.RevokedAt = &r
			m.pats[id] = pat
		}
	}
	return nil
}

func (m *MemoryStore) CreateAuditLog(_ context.Context, entry AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry.ID == uuid.Nil {
		entry.ID = uuid.New()
	}
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	if len(entry.Metadata) == 0 {
		entry.Metadata = json.RawMessage(`{}`)
	}
	m.audits = append(m.audits, entry)
	return nil
}

func (m *MemoryStore) ListAuditLogs(_ context.Context, q AuditQuery) ([]AuditLog, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	limit := q.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}

	var matched []AuditLog
	search := strings.ToLower(truncateRunes(strings.TrimSpace(q.Query), 128))
	for i := len(m.audits) - 1; i >= 0; i-- {
		a := m.audits[i]
		if q.Action != "" && a.Action != q.Action {
			continue
		}
		if q.AppID != "" && a.TargetAppID != q.AppID {
			continue
		}
		if search != "" {
			if !strings.Contains(strings.ToLower(a.ActorEmail), search) &&
				!strings.Contains(strings.ToLower(a.Action), search) &&
				!strings.Contains(strings.ToLower(a.TargetAppID), search) &&
				!strings.Contains(strings.ToLower(string(a.Metadata)), search) {
				continue
			}
		}
		matched = append(matched, a)
	}
	total := len(matched)
	if offset >= total {
		return []AuditLog{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total, nil
}

func (m *MemoryStore) IssueEmailVerificationCode(_ context.Context, rec EmailVerificationCode, resendCooldown time.Duration) (EmailVerificationCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	rec.Email = strings.ToLower(strings.TrimSpace(rec.Email))
	rec.Purpose = strings.TrimSpace(rec.Purpose)
	if rec.ID == uuid.Nil {
		rec.ID = uuid.New()
	}
	if rec.MaxAttempts <= 0 {
		rec.MaxAttempts = 5
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if resendCooldown > 0 {
		for i := len(m.emailCodes) - 1; i >= 0; i-- {
			existing := m.emailCodes[i]
			if existing.Email == rec.Email && existing.Purpose == rec.Purpose {
				if existing.CreatedAt.After(now.Add(-resendCooldown)) {
					return EmailVerificationCode{}, ErrCodeCooldown
				}
				break
			}
		}
	}
	for i := range m.emailCodes {
		if m.emailCodes[i].Email == rec.Email && m.emailCodes[i].Purpose == rec.Purpose && m.emailCodes[i].ConsumedAt == nil {
			consumed := now
			m.emailCodes[i].ConsumedAt = &consumed
		}
	}
	m.emailCodes = append(m.emailCodes, rec)
	return rec, nil
}

func (m *MemoryStore) VerifyAndConsumeEmailCode(_ context.Context, email, purpose, codeHash string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	email = strings.ToLower(strings.TrimSpace(email))
	purpose = strings.TrimSpace(purpose)
	for i := len(m.emailCodes) - 1; i >= 0; i-- {
		c := &m.emailCodes[i]
		if c.Email != email || c.Purpose != purpose || c.ConsumedAt != nil || !c.ExpiresAt.After(now) {
			continue
		}
		if c.Attempts >= c.MaxAttempts {
			return ErrInvalidOrExpiredCode
		}
		if subtle.ConstantTimeCompare([]byte(c.CodeHash), []byte(codeHash)) != 1 {
			c.Attempts++
			if c.Attempts >= c.MaxAttempts {
				consumed := now
				c.ConsumedAt = &consumed
			}
			return ErrInvalidOrExpiredCode
		}
		consumed := now
		c.ConsumedAt = &consumed
		return nil
	}
	return ErrInvalidOrExpiredCode
}

func (m *MemoryStore) GetSystemSetting(_ context.Context, key string) (string, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	val, ok := m.settings[strings.TrimSpace(key)]
	return val, ok, nil
}

func (m *MemoryStore) SetSystemSetting(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key = strings.TrimSpace(key)
	if m.settings == nil {
		m.settings = make(map[string]string)
	}
	m.settings[key] = strings.TrimSpace(value)
	return nil
}

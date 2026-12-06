package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrNotFound             = errors.New("not found")
	ErrConflict             = errors.New("conflict")
	ErrLimitReached         = errors.New("limit reached")
	ErrTOTPAlreadyEnabled   = errors.New("totp already enabled")
	ErrRefreshTokenReused   = errors.New("refresh token reused")
	ErrResetNotEligible     = errors.New("password reset not eligible")
	ErrCodeCooldown         = errors.New("verification code cooldown")
	ErrInvalidOrExpiredCode = errors.New("invalid or expired verification code")
)

const (
	GlobalRoleSuperAdmin = "super_admin"
	GlobalRoleAdmin      = "admin"
	GlobalRoleUser       = "user"

	LoginPolicyOpen          = "open"
	LoginPolicyGrantRequired = "grant_required"
	LoginPolicyDisabled      = "disabled"

	RegistrationPolicyOpen     = "open"
	RegistrationPolicyDisabled = "disabled"

	EmailCodePurposeRegister      = "register"
	EmailCodePurposeResetPassword = "reset_password"
)

type User struct {
	ID              uuid.UUID  `json:"id"`
	Email           string     `json:"email"`
	Name            string     `json:"name"`
	PasswordHash    string     `json:"-"`
	GlobalRole      string     `json:"global_role"`
	AvatarURL       string     `json:"avatar_url,omitempty"`
	Disabled        bool       `json:"disabled"`
	LegacySource    string     `json:"legacy_source,omitempty"`
	EmailVerifiedAt *time.Time `json:"email_verified_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type Session struct {
	ID          uuid.UUID `json:"id"`
	UserID      uuid.UUID `json:"user_id"`
	TokenHash   string    `json:"-"`
	CSRFSecret  string    `json:"-"`
	IPHash      string    `json:"ip_hash,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	MFAVerified bool      `json:"mfa_verified"`
	ExpiresAt   time.Time `json:"expires_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	CreatedAt   time.Time `json:"created_at"`
}

type TOTPRecord struct {
	UserID             uuid.UUID  `json:"user_id"`
	EncryptedSecret    []byte     `json:"-"`
	RecoveryCodeHashes []string   `json:"-"`
	Enabled            bool       `json:"enabled"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	LastUsedStep       int64      `json:"-"`
}

type PasskeyRecord struct {
	ID             uuid.UUID  `json:"id"`
	UserID         uuid.UUID  `json:"user_id"`
	Label          string     `json:"label"`
	CredentialID   []byte     `json:"-"`
	CredentialJSON []byte     `json:"-"`
	SignCount      uint32     `json:"sign_count"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type AppRoleDefinition struct {
	Role        string   `json:"role"`
	Label       string   `json:"label"`
	Permissions []string `json:"permissions"`
}

type LocalizedText struct {
	ZH string `json:"zh,omitempty"`
	EN string `json:"en,omitempty"`
}

func (l LocalizedText) IsEmpty() bool {
	return strings.TrimSpace(l.ZH) == "" && strings.TrimSpace(l.EN) == ""
}

type AppPublicMeta struct {
	Title       LocalizedText `json:"title,omitempty"`
	Tag         LocalizedText `json:"tag,omitempty"`
	Description LocalizedText `json:"description,omitempty"`
	Accent      string        `json:"accent,omitempty"`
}

func (m AppPublicMeta) IsEmpty() bool {
	return m.Title.IsEmpty() && m.Tag.IsEmpty() && m.Description.IsEmpty() && strings.TrimSpace(m.Accent) == ""
}

func (m AppPublicMeta) MarshalJSON() ([]byte, error) {
	type wire struct {
		Title       *LocalizedText `json:"title,omitempty"`
		Tag         *LocalizedText `json:"tag,omitempty"`
		Description *LocalizedText `json:"description,omitempty"`
		Accent      string         `json:"accent,omitempty"`
	}
	var w wire
	if !m.Title.IsEmpty() {
		t := m.Title
		w.Title = &t
	}
	if !m.Tag.IsEmpty() {
		t := m.Tag
		w.Tag = &t
	}
	if !m.Description.IsEmpty() {
		d := m.Description
		w.Description = &d
	}
	w.Accent = strings.TrimSpace(m.Accent)
	return json.Marshal(w)
}

// SanitizeAppPublicMeta trims strings, enforces safe field bounds, and validates the accent token.
func SanitizeAppPublicMeta(in AppPublicMeta) AppPublicMeta {
	trimRunes := func(s string, max int) string {
		s = strings.TrimSpace(s)
		r := []rune(s)
		if len(r) > max {
			return string(r[:max])
		}
		return s
	}
	accent := strings.ToLower(strings.TrimSpace(in.Accent))
	switch accent {
	case "blue", "violet", "teal", "slate":
	default:
		accent = ""
	}
	return AppPublicMeta{
		Title: LocalizedText{
			ZH: trimRunes(in.Title.ZH, 80),
			EN: trimRunes(in.Title.EN, 80),
		},
		Tag: LocalizedText{
			ZH: trimRunes(in.Tag.ZH, 40),
			EN: trimRunes(in.Tag.EN, 40),
		},
		Description: LocalizedText{
			ZH: trimRunes(in.Description.ZH, 240),
			EN: trimRunes(in.Description.EN, 240),
		},
		Accent: accent,
	}
}

type App struct {
	AppID                  string              `json:"app_id"`
	Name                   string              `json:"name"`
	Description            string              `json:"description,omitempty"`
	IconURL                string              `json:"icon_url,omitempty"`
	PublicURL              string              `json:"public_url,omitempty"`
	APIOrigin              string              `json:"api_origin,omitempty"`
	AdminPath              string              `json:"admin_path,omitempty"`
	UpstreamURL            string              `json:"upstream_url"`
	HealthURL              string              `json:"health_url,omitempty"`
	LoginPolicy            string              `json:"login_policy"`
	RegistrationPolicy     string              `json:"registration_policy"`
	LegacyTokenPassthrough bool                `json:"legacy_token_passthrough"`
	OAuthClientID          string              `json:"oauth_client_id"`
	OAuthRedirectURIs      []string            `json:"oauth_redirect_uris"`
	DefinedRoles           []AppRoleDefinition `json:"defined_roles"`
	PublicVisible          *bool               `json:"public_visible,omitempty"`
	PublicSortOrder        int                 `json:"public_sort_order"`
	PublicMeta             AppPublicMeta       `json:"public_meta,omitempty"`
	LastRegisteredAt       *time.Time          `json:"last_registered_at,omitempty"`
	CreatedAt              time.Time           `json:"created_at"`
	UpdatedAt              time.Time           `json:"updated_at"`
}

func (a App) IsPublicVisible() bool {
	return a.PublicVisible == nil || *a.PublicVisible
}

type UserAppGrant struct {
	UserID            uuid.UUID  `json:"user_id"`
	AppID             string     `json:"app_id"`
	AllowLogin        bool       `json:"allow_login"`
	AllowAdmin        bool       `json:"allow_admin"`
	AppRole           string     `json:"app_role"`
	CustomPermissions []string   `json:"custom_permissions"`
	GrantedBy         *uuid.UUID `json:"granted_by,omitempty"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type OAuthCode struct {
	CodeHash            string     `json:"-"`
	ClientID            string     `json:"client_id"`
	UserID              uuid.UUID  `json:"user_id"`
	RedirectURI         string     `json:"redirect_uri"`
	Scope               string     `json:"scope"`
	CodeChallenge       string     `json:"code_challenge"`
	CodeChallengeMethod string     `json:"code_challenge_method"`
	ExpiresAt           time.Time  `json:"expires_at"`
	UsedAt              *time.Time `json:"used_at,omitempty"`
}

type OAuthToken struct {
	ID               uuid.UUID  `json:"id"`
	UserID           uuid.UUID  `json:"user_id"`
	AppID            string     `json:"app_id"`
	AccessTokenHash  string     `json:"-"`
	RefreshTokenHash string     `json:"-"`
	Scopes           []string   `json:"scopes"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RefreshExpiresAt *time.Time `json:"refresh_expires_at,omitempty"`
	FamilyID         *uuid.UUID `json:"-"`
	FamilyExpiresAt  *time.Time `json:"-"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

type PersonalAccessToken struct {
	ID          uuid.UUID  `json:"id"`
	UserID      uuid.UUID  `json:"user_id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenHash   string     `json:"-"`
	AllowedApps []string   `json:"allowed_apps"`
	Scopes      []string   `json:"scopes"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type AuditLog struct {
	ID           uuid.UUID       `json:"id"`
	ActorID      *uuid.UUID      `json:"actor_id,omitempty"`
	ActorEmail   string          `json:"actor_email,omitempty"`
	Action       string          `json:"action"`
	TargetAppID  string          `json:"target_app_id,omitempty"`
	TargetUserID *uuid.UUID      `json:"target_user_id,omitempty"`
	IPHash       string          `json:"ip_hash,omitempty"`
	Metadata     json.RawMessage `json:"metadata"`
	CreatedAt    time.Time       `json:"created_at"`
}

type AuditQuery struct {
	Action string
	AppID  string
	Query  string
	Limit  int
	Offset int
}

const (
	SettingKeyDefaultAppLoginPolicy        = "default_app_login_policy"
	SettingKeyDefaultAppRegistrationPolicy = "default_app_registration_policy"
)

type EmailVerificationCode struct {
	ID          uuid.UUID  `json:"id"`
	Email       string     `json:"email"`
	Purpose     string     `json:"purpose"`
	CodeHash    string     `json:"-"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"max_attempts"`
	IPHash      string     `json:"-"`
	ExpiresAt   time.Time  `json:"expires_at"`
	ConsumedAt  *time.Time `json:"consumed_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type Store interface {
	Ping(ctx context.Context) error

	// Users
	CreateUser(ctx context.Context, u User) (User, error)
	UpsertMigratedUser(ctx context.Context, u User, forceUpdate bool) (User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	ListSuperAdmins(ctx context.Context) ([]User, error)
	CountSuperAdmins(ctx context.Context) (int, error)
	UpdateUserAdmin(ctx context.Context, id uuid.UUID, name, globalRole string, disabled bool) error
	UpdateUserPassword(ctx context.Context, id uuid.UUID, passwordHash string) error
	UpdateUserPasswordIfResetEligible(ctx context.Context, id uuid.UUID, passwordHash string) error

	// Sessions
	CreateSession(ctx context.Context, s Session) error
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (*Session, error)
	TouchSession(ctx context.Context, id uuid.UUID, seenAt time.Time) error
	MarkSessionMFAVerified(ctx context.Context, id uuid.UUID) error
	ListSessionsByUser(ctx context.Context, userID uuid.UUID) ([]Session, error)
	DeleteSession(ctx context.Context, id uuid.UUID) error
	DeleteSessionByIDForUser(ctx context.Context, id, userID uuid.UUID) error
	DeleteOtherSessionsForUser(ctx context.Context, userID, keepSessionID uuid.UUID) error
	DeleteSessionsByUser(ctx context.Context, userID uuid.UUID) error

	// TOTP
	GetTOTP(ctx context.Context, userID uuid.UUID) (*TOTPRecord, error)
	UpsertTOTP(ctx context.Context, rec TOTPRecord) error
	UpsertPendingTOTP(ctx context.Context, rec TOTPRecord) error
	AdvanceTOTPStep(ctx context.Context, userID uuid.UUID, step int64) (bool, error)
	ConsumeRecoveryCode(ctx context.Context, userID uuid.UUID, codeHash string) (bool, error)
	DeleteTOTP(ctx context.Context, userID uuid.UUID) error
	ListEnabledTOTPUsers(ctx context.Context) (map[uuid.UUID]bool, error)

	// Passkeys
	CreatePasskey(ctx context.Context, rec PasskeyRecord) error
	CreatePasskeyWithLimit(ctx context.Context, rec PasskeyRecord, maxPerUser int) error
	ListPasskeys(ctx context.Context, userID uuid.UUID) ([]PasskeyRecord, error)
	GetUserIDByCredentialID(ctx context.Context, credID []byte) (*uuid.UUID, error)
	UpdatePasskeySignCount(ctx context.Context, credID []byte, signCount uint32, usedAt time.Time) error
	UpdatePasskeyAfterLogin(ctx context.Context, credID, credJSON []byte, signCount uint32, usedAt time.Time) error
	DeletePasskey(ctx context.Context, id, userID uuid.UUID) error
	CountPasskeysByUser(ctx context.Context) (map[uuid.UUID]int, error)

	// Apps & Grants
	RegisterApp(ctx context.Context, app App, preserveExistingPolicy bool) (App, error)
	GetAppByID(ctx context.Context, appID string) (*App, error)
	GetAppByOAuthClientID(ctx context.Context, clientID string) (*App, error)
	ListApps(ctx context.Context) ([]App, error)
	CountApps(ctx context.Context) (int, error)
	UpdateAppLoginPolicy(ctx context.Context, appID, loginPolicy string) (*App, error)
	UpdateAppPolicies(ctx context.Context, appID, loginPolicy, registrationPolicy string) (*App, error)
	UpdateAppPortalMeta(ctx context.Context, appID string, publicVisible bool, sortOrder int, meta AppPublicMeta) (*App, error)

	GetUserAppGrant(ctx context.Context, userID uuid.UUID, appID string) (*UserAppGrant, error)
	ListAllUserAppGrants(ctx context.Context) ([]UserAppGrant, error)
	ListUserAppGrantsByUser(ctx context.Context, userID uuid.UUID) ([]UserAppGrant, error)
	UpsertUserAppGrant(ctx context.Context, grant UserAppGrant) (UserAppGrant, error)
	EnsureUserAppGrantIfAbsent(ctx context.Context, grant UserAppGrant) error
	RevokeAdminGrantsByUser(ctx context.Context, userID uuid.UUID) error

	// OAuth2
	CreateOAuthCode(ctx context.Context, code OAuthCode) error
	ConsumeOAuthCode(ctx context.Context, codeHash string, now time.Time) (*OAuthCode, error)
	DeleteOAuthCodesByUser(ctx context.Context, userID uuid.UUID) error
	CreateOAuthToken(ctx context.Context, tok OAuthToken) error
	GetOAuthTokenByAccessHash(ctx context.Context, hash string) (*OAuthToken, error)
	GetOAuthTokenByRefreshHash(ctx context.Context, hash string) (*OAuthToken, error)
	ConsumeOAuthRefreshToken(ctx context.Context, refreshHash, appID string, now time.Time) (*OAuthToken, error)
	RevokeOAuthToken(ctx context.Context, id uuid.UUID, revokedAt time.Time) error
	RevokeOAuthTokensByUser(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error

	// Maintenance
	CleanupExpired(ctx context.Context, now time.Time) error

	// PATs
	CreatePAT(ctx context.Context, pat PersonalAccessToken) error
	CreatePATWithLimit(ctx context.Context, pat PersonalAccessToken, maxActive int) error
	GetPATByHash(ctx context.Context, hash string) (*PersonalAccessToken, error)
	TouchPAT(ctx context.Context, id uuid.UUID, usedAt time.Time) error
	ListPATsByUser(ctx context.Context, userID uuid.UUID) ([]PersonalAccessToken, error)
	RevokePAT(ctx context.Context, id, userID uuid.UUID, revokedAt time.Time) error
	RevokePATsByUser(ctx context.Context, userID uuid.UUID, revokedAt time.Time) error

	// Email Verification Codes
	IssueEmailVerificationCode(ctx context.Context, rec EmailVerificationCode, resendCooldown time.Duration) (EmailVerificationCode, error)
	VerifyAndConsumeEmailCode(ctx context.Context, email, purpose, codeHash string, now time.Time) error

	// System Settings
	GetSystemSetting(ctx context.Context, key string) (string, bool, error)
	SetSystemSetting(ctx context.Context, key, value string) error

	// Audit Logs
	CreateAuditLog(ctx context.Context, entry AuditLog) error
	ListAuditLogs(ctx context.Context, q AuditQuery) ([]AuditLog, int, error)
}

package bootstrap

import (
	"context"
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
)

// InitSuperAdminOptions configures creating or resetting the initial super_admin account.
type InitSuperAdminOptions struct {
	Email      string
	Name       string
	Password   string
	ForceReset bool
}

// InitSuperAdminResult reports the outcome of InitSuperAdmin.
type InitSuperAdminResult struct {
	User              store.User
	Created           bool
	PasswordUpdated   bool
	GeneratedPassword string
}

// InitSuperAdmin creates or forcefully promotes/resets a super_admin user and ensures full app grants.
func InitSuperAdmin(ctx context.Context, st store.Store, opts InitSuperAdminOptions) (*InitSuperAdminResult, error) {
	email := strings.ToLower(strings.TrimSpace(opts.Email))
	if email == "" {
		return nil, fmt.Errorf("email is required")
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || !strings.EqualFold(parsed.Address, email) || !strings.Contains(email, "@") {
		return nil, fmt.Errorf("invalid email address %q", opts.Email)
	}

	name := strings.TrimSpace(opts.Name)
	plainPassword := opts.Password
	generated := ""
	if plainPassword == "" {
		pwd, err := crypto.GenerateHighEntropyPassword()
		if err != nil {
			return nil, fmt.Errorf("generate password: %w", err)
		}
		plainPassword = pwd
		generated = pwd
	}
	if len(plainPassword) < 8 || len(plainPassword) > 128 {
		return nil, fmt.Errorf("password must be 8 to 128 characters")
	}
	hash, err := crypto.HashPassword(plainPassword)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	existing, err := st.GetUserByEmail(ctx, email)
	if err != nil {
		return nil, err
	}

	var targetUser store.User
	var created, updated bool
	action := "user.super_admin.initialized"
	if existing == nil {
		if name == "" {
			name = "Citadel Super Admin"
		}
		u, err := st.CreateUser(ctx, store.User{
			Email:           email,
			Name:            name,
			PasswordHash:    hash,
			GlobalRole:      store.GlobalRoleSuperAdmin,
			Disabled:        false,
			EmailVerifiedAt: &now,
			CreatedAt:       now,
			UpdatedAt:       now,
		})
		if err != nil {
			return nil, err
		}
		targetUser = u
		created = true
	} else {
		if !opts.ForceReset {
			return nil, fmt.Errorf("user %s already exists (global_role=%s); pass --force-reset to promote and reset password", existing.Email, existing.GlobalRole)
		}
		targetName := name
		if targetName == "" {
			targetName = existing.Name
		}
		if err := st.UpdateUserAdmin(ctx, existing.ID, targetName, store.GlobalRoleSuperAdmin, false); err != nil {
			return nil, err
		}
		if err := st.UpdateUserPassword(ctx, existing.ID, hash); err != nil {
			return nil, err
		}
		if err := st.DeleteSessionsByUser(ctx, existing.ID); err != nil {
			return nil, fmt.Errorf("revoke sessions: %w", err)
		}
		if err := st.RevokeOAuthTokensByUser(ctx, existing.ID, now); err != nil {
			return nil, fmt.Errorf("revoke oauth tokens: %w", err)
		}
		if err := st.DeleteOAuthCodesByUser(ctx, existing.ID); err != nil {
			return nil, fmt.Errorf("revoke oauth codes: %w", err)
		}
		if err := st.RevokePATsByUser(ctx, existing.ID, now); err != nil {
			return nil, fmt.Errorf("revoke personal access tokens: %w", err)
		}
		refetched, err := st.GetUserByID(ctx, existing.ID)
		if err != nil {
			return nil, err
		}
		if refetched != nil {
			targetUser = *refetched
		} else {
			targetUser = *existing
			targetUser.Name = targetName
			targetUser.GlobalRole = store.GlobalRoleSuperAdmin
			targetUser.Disabled = false
		}
		updated = true
		action = "user.super_admin.reset"
	}

	apps, err := st.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		if err := st.EnsureUserAppGrantIfAbsent(ctx, store.UserAppGrant{
			UserID:            targetUser.ID,
			AppID:             a.AppID,
			AllowLogin:        true,
			AllowAdmin:        true,
			AppRole:           "admin",
			CustomPermissions: []string{},
		}); err != nil {
			return nil, err
		}
	}

	meta, _ := json.Marshal(map[string]any{
		"created":          created,
		"password_updated": updated,
		"email":            targetUser.Email,
	})
	_ = st.CreateAuditLog(ctx, store.AuditLog{
		ActorID:      &targetUser.ID,
		ActorEmail:   targetUser.Email,
		Action:       action,
		TargetUserID: &targetUser.ID,
		Metadata:     meta,
		CreatedAt:    now,
	})

	return &InitSuperAdminResult{
		User:              targetUser,
		Created:           created,
		PasswordUpdated:   updated,
		GeneratedPassword: generated,
	}, nil
}

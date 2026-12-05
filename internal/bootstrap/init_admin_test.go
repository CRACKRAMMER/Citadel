package bootstrap

import (
	"context"
	"strings"
	"testing"

	"github.com/CRACKRAMMER/Citadel/internal/crypto"
	"github.com/CRACKRAMMER/Citadel/internal/store"
)

func TestInitSuperAdminCustomAndGeneratedAndForceReset(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()

	_, err := st.RegisterApp(ctx, store.App{
		AppID:       "inkplay",
		Name:        "InkPlay",
		UpstreamURL: "http://127.0.0.1:8081",
		LoginPolicy: store.LoginPolicyOpen,
	}, false)
	if err != nil {
		t.Fatalf("RegisterApp: %v", err)
	}

	// 1. Custom email, name, and password
	res, err := InitSuperAdmin(ctx, st, InitSuperAdminOptions{
		Email:    "RootAdmin@Example.com ",
		Name:     "Custom Root",
		Password: "CustomStrongPassword!2026",
	})
	if err != nil {
		t.Fatalf("InitSuperAdmin custom failed: %v", err)
	}
	if !res.Created || res.GeneratedPassword != "" {
		t.Fatalf("expected Created=true and empty GeneratedPassword, got %+v", res)
	}
	if res.User.GlobalRole != store.GlobalRoleSuperAdmin || res.User.Name != "Custom Root" || res.User.Email != "rootadmin@example.com" {
		t.Fatalf("unexpected user: %+v", res.User)
	}
	ok, err := crypto.VerifyPassword("CustomStrongPassword!2026", res.User.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("expected custom password to verify")
	}
	grant, err := st.GetUserAppGrant(ctx, res.User.ID, "inkplay")
	if err != nil || grant == nil || !grant.AllowAdmin || grant.AppRole != "admin" {
		t.Fatalf("expected admin grant on inkplay, got %+v err=%v", grant, err)
	}

	// 2. Duplicate without ForceReset must fail
	if _, err := InitSuperAdmin(ctx, st, InitSuperAdminOptions{
		Email:    "rootadmin@example.com",
		Password: "AnotherPassword!2026",
	}); err == nil || !strings.Contains(err.Error(), "force-reset") {
		t.Fatalf("expected duplicate rejection mentioning --force-reset, got %v", err)
	}

	// 3. Generated password + ForceReset promotion of ordinary user
	userPassHash, _ := crypto.HashPassword("UserOldPass123!")
	_, err = st.CreateUser(ctx, store.User{
		Email:        "member@example.com",
		Name:         "Member",
		PasswordHash: userPassHash,
		GlobalRole:   store.GlobalRoleUser,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	resetRes, err := InitSuperAdmin(ctx, st, InitSuperAdminOptions{
		Email:      "member@example.com",
		Name:       "Promoted Admin",
		ForceReset: true,
	})
	if err != nil {
		t.Fatalf("InitSuperAdmin force reset failed: %v", err)
	}
	if resetRes.Created || !resetRes.PasswordUpdated || resetRes.GeneratedPassword == "" {
		t.Fatalf("expected PasswordUpdated=true and GeneratedPassword set, got %+v", resetRes)
	}
	if resetRes.User.GlobalRole != store.GlobalRoleSuperAdmin || resetRes.User.Name != "Promoted Admin" {
		t.Fatalf("expected promoted super_admin, got %+v", resetRes.User)
	}
	ok, err = crypto.VerifyPassword(resetRes.GeneratedPassword, resetRes.User.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("expected generated password to verify")
	}
}

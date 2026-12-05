package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/CRACKRAMMER/Citadel/internal/store"
)

type manifestFile struct {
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
}

// DefaultApps returns no hardcoded deployment-specific applications in the open-source distribution.
// Downstream applications should register dynamically via POST /internal/v1/apps/register
// or be provided as *.manifest.json files inside CITADEL_MANIFESTS_DIR.
func DefaultApps() []store.App {
	return nil
}

// LoadApps loads any *.manifest.json files present in manifestsDir.
func LoadApps(manifestsDir string) ([]store.App, error) {
	byID := make(map[string]store.App)
	for _, a := range DefaultApps() {
		byID[a.AppID] = a
	}

	if strings.TrimSpace(manifestsDir) != "" {
		entries, err := os.ReadDir(manifestsDir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("read manifests dir %q: %w", manifestsDir, err)
			}
		} else {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".manifest.json") {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(manifestsDir, e.Name()))
				if err != nil {
					return nil, err
				}
				var mf manifestFile
				if err := json.Unmarshal(raw, &mf); err != nil {
					return nil, err
				}
				appID := strings.ToLower(strings.TrimSpace(mf.AppID))
				if appID == "" || strings.TrimSpace(mf.UpstreamURL) == "" {
					continue
				}
				policy := strings.TrimSpace(mf.LoginPolicy)
				if policy != store.LoginPolicyOpen && policy != store.LoginPolicyGrantRequired && policy != store.LoginPolicyDisabled {
					policy = store.LoginPolicyOpen
				}
				regPolicy := strings.TrimSpace(mf.RegistrationPolicy)
				if regPolicy != store.RegistrationPolicyOpen && regPolicy != store.RegistrationPolicyDisabled {
					if prev, ok := byID[appID]; ok && prev.RegistrationPolicy != "" {
						regPolicy = prev.RegistrationPolicy
					} else {
						regPolicy = store.RegistrationPolicyDisabled
					}
				}
				sortOrder := 0
				if mf.PublicSortOrder != nil {
					sortOrder = *mf.PublicSortOrder
				}
				var pubMeta store.AppPublicMeta
				if mf.PublicMeta != nil {
					pubMeta = store.SanitizeAppPublicMeta(*mf.PublicMeta)
				}
				app := store.App{
					AppID:                  appID,
					Name:                   mf.Name,
					Description:            mf.Description,
					IconURL:                mf.IconURL,
					PublicURL:              strings.TrimRight(mf.PublicURL, "/"),
					APIOrigin:              strings.TrimRight(mf.APIOrigin, "/"),
					AdminPath:              mf.AdminPath,
					UpstreamURL:            strings.TrimRight(mf.UpstreamURL, "/"),
					HealthURL:              mf.HealthURL,
					LoginPolicy:            policy,
					RegistrationPolicy:     regPolicy,
					LegacyTokenPassthrough: mf.LegacyTokenPassthrough,
					OAuthClientID:          "cit_app_" + appID,
					OAuthRedirectURIs:      mf.OAuthRedirectURIs,
					DefinedRoles:           mf.DefinedRoles,
					PublicVisible:          mf.PublicVisible,
					PublicSortOrder:        sortOrder,
					PublicMeta:             pubMeta,
				}
				if err := store.ValidateAndNormalizeApp(&app); err != nil {
					return nil, fmt.Errorf("invalid manifest %s: %w", e.Name(), err)
				}
				byID[app.AppID] = app
			}
		}
	}

	keys := make([]string, 0, len(byID))
	for k := range byID {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]store.App, 0, len(keys))
	for _, k := range keys {
		out = append(out, byID[k])
	}
	return out, nil
}

// EnsureDefaultAppsAndSuperAdminGrants idempotently seeds manifest apps (preserving UI policies)
// and ensures every super_admin holds explicit default admin grants on them.
func EnsureDefaultAppsAndSuperAdminGrants(ctx context.Context, st store.Store, manifestsDir string) ([]store.App, error) {
	apps, err := LoadApps(manifestsDir)
	if err != nil {
		return nil, err
	}
	registered := make([]store.App, 0, len(apps))
	for _, a := range apps {
		saved, err := st.RegisterApp(ctx, a, true)
		if err != nil {
			return nil, err
		}
		registered = append(registered, saved)
	}

	admins, err := st.ListSuperAdmins(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range admins {
		for _, a := range registered {
			if err := st.EnsureUserAppGrantIfAbsent(ctx, store.UserAppGrant{
				UserID:            u.ID,
				AppID:             a.AppID,
				AllowLogin:        true,
				AllowAdmin:        true,
				AppRole:           "admin",
				CustomPermissions: []string{},
			}); err != nil {
				return nil, err
			}
		}
	}
	return registered, nil
}

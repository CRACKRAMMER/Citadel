package store

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	reAppID      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	reRoleName   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	rePermission = regexp.MustCompile(`^[a-z0-9_:*.-]{1,64}$`)
	reURIScheme  = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,31}$`)
)

var forbiddenRedirectSchemes = map[string]struct{}{
	"javascript": {},
	"data":       {},
	"vbscript":   {},
	"file":       {},
	"blob":       {},
	"about":      {},
	"mailto":     {},
	"tel":        {},
	"sms":        {},
	"ftp":        {},
}

func containsCTL(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateHTTPURL(raw string, required bool, stripTrailingSlash bool) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		if required {
			return "", fmt.Errorf("url is required")
		}
		return "", nil
	}
	if len(v) > 512 || containsCTL(v) || strings.ContainsRune(v, '#') {
		return "", fmt.Errorf("invalid url")
	}
	u, err := url.Parse(v)
	if err != nil {
		return "", fmt.Errorf("invalid url")
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("url must use http(s) with host and no userinfo")
	}
	if stripTrailingSlash {
		v = strings.TrimRight(v, "/")
	}
	return v, nil
}

func ValidateSafeIconURL(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 512 || containsCTL(v) || strings.ContainsAny(v, "'\"()\\<>; \t\r\n") {
		return "", fmt.Errorf("invalid icon_url")
	}
	if strings.HasPrefix(v, "/") {
		if strings.HasPrefix(v, "//") {
			return "", fmt.Errorf("invalid relative icon_url")
		}
		return v, nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid icon_url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("icon_url must use http(s) or relative path")
	}
	return v, nil
}

func ValidateOAuthRedirectURI(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || len(v) > 512 || containsCTL(v) || strings.ContainsRune(v, '#') || strings.ContainsRune(v, '\\') {
		return "", fmt.Errorf("invalid oauth_redirect_uri")
	}
	u, err := url.Parse(v)
	if err != nil || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("invalid oauth_redirect_uri")
	}
	scheme := strings.ToLower(u.Scheme)
	if !reURIScheme.MatchString(scheme) {
		return "", fmt.Errorf("invalid oauth_redirect_uri scheme")
	}
	if _, forbidden := forbiddenRedirectSchemes[scheme]; forbidden {
		return "", fmt.Errorf("forbidden oauth_redirect_uri scheme %q", scheme)
	}
	if (scheme == "http" || scheme == "https") && u.Host == "" {
		return "", fmt.Errorf("http(s) oauth_redirect_uri requires host")
	}
	return v, nil
}

func ValidateAdminPath(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 128 || containsCTL(v) || !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.ContainsAny(v, "\\?# \t") {
		return "", fmt.Errorf("invalid admin_path")
	}
	return v, nil
}

func ValidatePermissionToken(p string) bool {
	return rePermission.MatchString(strings.TrimSpace(p))
}

func ValidateRoleName(r string) bool {
	return reRoleName.MatchString(strings.TrimSpace(r))
}

// ValidateAndNormalizeApp validates and normalizes an App manifest prior to persistence.
func ValidateAndNormalizeApp(app *App) error {
	if app == nil {
		return fmt.Errorf("app is nil")
	}
	app.AppID = strings.ToLower(strings.TrimSpace(app.AppID))
	if !reAppID.MatchString(app.AppID) {
		return fmt.Errorf("invalid app_id %q", app.AppID)
	}
	app.Name = truncateRunes(strings.TrimSpace(app.Name), 120)
	if app.Name == "" {
		app.Name = app.AppID
	}
	if containsCTL(app.Name) {
		return fmt.Errorf("invalid app name")
	}
	app.Description = truncateRunes(strings.TrimSpace(app.Description), 500)

	var err error
	if app.UpstreamURL, err = validateHTTPURL(app.UpstreamURL, true, true); err != nil {
		return fmt.Errorf("upstream_url: %w", err)
	}
	if app.PublicURL, err = validateHTTPURL(app.PublicURL, false, true); err != nil {
		return fmt.Errorf("public_url: %w", err)
	}
	if app.APIOrigin, err = validateHTTPURL(app.APIOrigin, false, true); err != nil {
		return fmt.Errorf("api_origin: %w", err)
	}
	if app.HealthURL, err = validateHTTPURL(app.HealthURL, false, false); err != nil {
		return fmt.Errorf("health_url: %w", err)
	}
	if app.AdminPath, err = ValidateAdminPath(app.AdminPath); err != nil {
		return err
	}
	if app.IconURL, err = ValidateSafeIconURL(app.IconURL); err != nil {
		return err
	}

	if app.LoginPolicy == "" {
		app.LoginPolicy = LoginPolicyOpen
	}
	if app.LoginPolicy != LoginPolicyOpen && app.LoginPolicy != LoginPolicyGrantRequired && app.LoginPolicy != LoginPolicyDisabled {
		return fmt.Errorf("invalid login_policy %q", app.LoginPolicy)
	}
	if app.RegistrationPolicy == "" {
		app.RegistrationPolicy = RegistrationPolicyDisabled
	}
	if app.RegistrationPolicy != RegistrationPolicyOpen && app.RegistrationPolicy != RegistrationPolicyDisabled {
		return fmt.Errorf("invalid registration_policy %q", app.RegistrationPolicy)
	}

	if len(app.OAuthRedirectURIs) > 32 {
		return fmt.Errorf("too many oauth_redirect_uris (max 32)")
	}
	cleanURIs := make([]string, 0, len(app.OAuthRedirectURIs))
	for _, rawURI := range app.OAuthRedirectURIs {
		u, uErr := ValidateOAuthRedirectURI(rawURI)
		if uErr != nil {
			return uErr
		}
		cleanURIs = append(cleanURIs, u)
	}
	app.OAuthRedirectURIs = cleanURIs

	if len(app.DefinedRoles) > 32 {
		return fmt.Errorf("too many defined_roles (max 32)")
	}
	cleanRoles := make([]AppRoleDefinition, 0, len(app.DefinedRoles))
	for _, role := range app.DefinedRoles {
		rn := strings.ToLower(strings.TrimSpace(role.Role))
		if !ValidateRoleName(rn) {
			return fmt.Errorf("invalid role name %q", role.Role)
		}
		if len(role.Permissions) > 64 {
			return fmt.Errorf("too many permissions in role %q (max 64)", rn)
		}
		perms := make([]string, 0, len(role.Permissions))
		for _, p := range role.Permissions {
			pt := strings.TrimSpace(p)
			if !ValidatePermissionToken(pt) {
				return fmt.Errorf("invalid permission %q in role %q", p, rn)
			}
			perms = append(perms, pt)
		}
		cleanRoles = append(cleanRoles, AppRoleDefinition{
			Role:        rn,
			Label:       truncateRunes(strings.TrimSpace(role.Label), 80),
			Permissions: perms,
		})
	}
	app.DefinedRoles = cleanRoles
	app.OAuthClientID = "cit_app_" + app.AppID
	app.PublicMeta = SanitizeAppPublicMeta(app.PublicMeta)
	return nil
}

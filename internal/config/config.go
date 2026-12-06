package config

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/CRACKRAMMER/Citadel/internal/crypto"
)

var dockerBridgeNameRe = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// Branding defines public white-label identity fields exposed to the UI and downstream apps.
type Branding struct {
	Name               string `json:"name"`
	Mark               string `json:"mark"`
	LogoURL            string `json:"logo_url"`
	IconURL            string `json:"icon_url"`
	FaviconURL         string `json:"favicon_url"`
	Subtitle           string `json:"subtitle"`
	PublicHost         string `json:"public_host"`
	WebAuthnRPID       string `json:"webauthn_rp_id"`
	DefaultBackground  string `json:"default_background"`
	BackgroundImageURL string `json:"background_image_url"`
	AllowRegistration  bool   `json:"allow_registration"`
}

// Config holds runtime configuration for citadeld.
type Config struct {
	DatabaseURL      string
	MasterKey        [32]byte
	HasMasterKey     bool
	SessionSecret    []byte
	InternalSecret   string
	HeaderHMACSecret string
	PublicURL        string
	InternalURL      string
	ListenAddr       string
	ExtraListenAddrs []string
	AutoDockerBridge bool
	ManifestsDir     string
	WebAuthnRPID     string
	WebAuthnOrigins  []string
	CORSExtraOrigins []string
	TrustedIPHeader  string
	TrustedProxies   []netip.Prefix
	DevMode          bool

	// Branding / White-label (defaults to "Citadel" in open-source repo)
	BrandName          string
	BrandMark          string
	BrandLogoURL       string
	BrandFaviconURL    string
	BrandSubtitle      string
	DefaultBackground  string
	BackgroundImageURL string

	// Self-registration & email OTP verification
	AllowRegistration              bool
	AllowStandaloneRegistration    bool
	DefaultAppLoginPolicy          string
	DefaultAppRegistrationPolicy   string
	MailProvider                   string
	MailFrom                string
	MailBrandName           string
	ResendAPIKey            string
	CFEmailAccountID        string
	CFEmailAPIToken         string
	SMTPHost                string
	SMTPPort                int
	SMTPUser                string
	SMTPPass                string
	EmailOTPTTLSeconds      int
	EmailOTPCooldownSeconds int

	// Cloudflare Turnstile
	TurnstileSiteKey   string
	TurnstileSecretKey string
	TurnstileHostnames []string

	// Initial super_admin bootstrap
	InitAdminEmail    string
	InitAdminName     string
	InitAdminPassword string
}

// Load reads configuration from environment variables.
// When requireSecrets is true, production cryptographic secrets are validated strictly.
func Load(requireSecrets bool) (*Config, error) {
	devMode := getEnvBool("CITADEL_DEV_MODE", false)
	rawPublicURL := strings.TrimSpace(os.Getenv("CITADEL_PUBLIC_URL"))
	publicURL := strings.TrimRight(rawPublicURL, "/")
	if publicURL == "" {
		if requireSecrets && !devMode {
			return nil, fmt.Errorf("CITADEL_PUBLIC_URL is required in production (must use https://)")
		}
		publicURL = "http://localhost:8082"
	} else if requireSecrets && !devMode {
		pu, err := url.Parse(publicURL)
		if err != nil || !strings.EqualFold(pu.Scheme, "https") || pu.Host == "" {
			return nil, fmt.Errorf("CITADEL_PUBLIC_URL must be a valid https:// URL in production")
		}
	}
	internalURL := strings.TrimRight(getEnvOr("CITADEL_INTERNAL_URL", "http://127.0.0.1:8082"), "/")
	listenAddr := getEnvOr("CITADEL_LISTEN_ADDR", "127.0.0.1:8082")

	var extraAddrs []string
	if rawExtra := strings.TrimSpace(os.Getenv("CITADEL_EXTRA_LISTEN_ADDRS")); rawExtra != "" {
		for _, item := range strings.Split(rawExtra, ",") {
			if s := strings.TrimSpace(item); s != "" {
				extraAddrs = append(extraAddrs, s)
			}
		}
	}

	rawMaster := strings.TrimSpace(os.Getenv("CITADEL_MASTER_KEY"))
	var masterKey [32]byte
	hasMasterKey := false
	if rawMaster != "" {
		derived, err := crypto.DeriveMasterKey(rawMaster)
		if err != nil {
			return nil, fmt.Errorf("invalid CITADEL_MASTER_KEY: %w", err)
		}
		masterKey = derived
		hasMasterKey = true
	} else if !requireSecrets || devMode {
		if _, err := rand.Read(masterKey[:]); err != nil {
			return nil, fmt.Errorf("generate ephemeral master key: %w", err)
		}
	} else {
		return nil, fmt.Errorf("CITADEL_MASTER_KEY is required")
	}

	rawSess := strings.TrimSpace(os.Getenv("SESSION_SECRET"))
	var sessKey []byte
	if rawSess != "" {
		if requireSecrets && !devMode && len(rawSess) < 32 {
			return nil, fmt.Errorf("SESSION_SECRET must be at least 32 characters in production")
		}
		sum := sha256.Sum256([]byte(rawSess))
		sessKey = sum[:]
	} else {
		derivedSess := crypto.DeriveSubkey(masterKey[:], "session-secret")
		sessKey = derivedSess[:]
	}

	internalSecret := strings.TrimSpace(os.Getenv("CITADEL_INTERNAL_SECRET"))
	headerHMACSecret := strings.TrimSpace(os.Getenv("CITADEL_HEADER_HMAC_SECRET"))
	if requireSecrets && !devMode {
		if len(internalSecret) < 32 {
			return nil, fmt.Errorf("CITADEL_INTERNAL_SECRET is required and must be at least 32 characters")
		}
		if len(headerHMACSecret) < 32 {
			return nil, fmt.Errorf("CITADEL_HEADER_HMAC_SECRET is required and must be at least 32 characters")
		}
	}

	rpID := strings.TrimSpace(os.Getenv("CITADEL_WEBAUTHN_RPID"))
	var origins []string
	var publicHost string
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		host := u.Hostname()
		publicHost = host
		if rpID == "" {
			rpID = host
		}
		if u.Scheme != "" && u.Host != "" {
			origins = append(origins, u.Scheme+"://"+u.Host)
		}
	}
	if rpID == "" {
		rpID = "localhost"
	}
	if len(origins) == 0 {
		origins = []string{"http://localhost:8082"}
	}

	var corsExtraOrigins []string
	if rawCORS := strings.TrimSpace(os.Getenv("CITADEL_CORS_EXTRA_ORIGINS")); rawCORS != "" {
		seenCORS := make(map[string]struct{})
		for _, item := range strings.Split(rawCORS, ",") {
			if norm := NormalizeOrigin(strings.TrimRight(strings.TrimSpace(item), "/")); norm != "" {
				if _, exists := seenCORS[norm]; !exists {
					seenCORS[norm] = struct{}{}
					corsExtraOrigins = append(corsExtraOrigins, norm)
				}
			}
		}
	}

	var turnstileHostnames []string
	if rawHosts := strings.TrimSpace(os.Getenv("CITADEL_TURNSTILE_HOSTNAMES")); rawHosts != "" {
		for _, item := range strings.Split(rawHosts, ",") {
			if h := strings.ToLower(strings.TrimSpace(item)); h != "" {
				turnstileHostnames = append(turnstileHostnames, h)
			}
		}
	} else if publicHost != "" {
		turnstileHostnames = append(turnstileHostnames, strings.ToLower(publicHost))
	}

	resendKey := strings.TrimSpace(os.Getenv("RESEND_API_KEY"))
	cfEmailAccountID := strings.TrimSpace(os.Getenv("CF_EMAIL_ACCOUNT_ID"))
	cfEmailAPIToken := strings.TrimSpace(os.Getenv("CF_EMAIL_API_TOKEN"))
	smtpHost := strings.TrimSpace(os.Getenv("CITADEL_SMTP_HOST"))
	mailProvider := strings.ToLower(strings.TrimSpace(os.Getenv("CITADEL_MAIL_PROVIDER")))
	if mailProvider == "" {
		switch {
		case resendKey != "":
			mailProvider = "resend"
		case cfEmailAccountID != "" && cfEmailAPIToken != "":
			mailProvider = "cloudflare"
		case smtpHost != "":
			mailProvider = "smtp"
		case devMode:
			mailProvider = "log"
		default:
			mailProvider = "disabled"
		}
	}
	if requireSecrets && !devMode && (mailProvider == "log" || mailProvider == "noop") {
		return nil, fmt.Errorf("CITADEL_MAIL_PROVIDER=%q is not permitted in production (set CITADEL_DEV_MODE=true for local testing)", mailProvider)
	}

	brandName := sanitizeBrandText(getEnvOr("CITADEL_BRAND_NAME", "Citadel"), 40)
	if brandName == "" {
		brandName = "Citadel"
	}
	brandMark := sanitizeBrandText(os.Getenv("CITADEL_BRAND_MARK"), 12)
	brandLogoURL := SanitizeBrandLogoURL(os.Getenv("CITADEL_BRAND_LOGO_URL"))
	brandFaviconURL := SanitizeBrandLogoURL(os.Getenv("CITADEL_BRAND_FAVICON_URL"))
	brandBgURL := SanitizeBrandLogoURL(os.Getenv("CITADEL_BRAND_BG_URL"))
	defaultBg := SanitizeBackgroundPreset(os.Getenv("CITADEL_DEFAULT_BACKGROUND"), brandBgURL != "")
	brandSubtitle := sanitizeBrandText(getEnvOr("CITADEL_BRAND_SUBTITLE", "Single Sign-On Gate"), 80)
	if brandSubtitle == "" {
		brandSubtitle = "Single Sign-On Gate"
	}
	mailBrandName := sanitizeBrandText(getEnvOr("CITADEL_MAIL_BRAND_NAME", brandName), 60)
	if mailBrandName == "" {
		mailBrandName = brandName
	}

	trustedIPHeader := strings.TrimSpace(os.Getenv("CITADEL_TRUSTED_IP_HEADER"))
	if strings.ContainsAny(trustedIPHeader, " \t\r\n:") {
		trustedIPHeader = ""
	}
	trustedProxies := parseTrustedProxies(os.Getenv("CITADEL_TRUSTED_PROXIES"))

	defaultAppLoginPolicy := strings.ToLower(strings.TrimSpace(os.Getenv("CITADEL_DEFAULT_APP_LOGIN_POLICY")))
	switch defaultAppLoginPolicy {
	case "open", "grant_required", "disabled":
	default:
		defaultAppLoginPolicy = "grant_required"
	}
	defaultAppRegPolicy := strings.ToLower(strings.TrimSpace(os.Getenv("CITADEL_DEFAULT_APP_REGISTRATION_POLICY")))
	switch defaultAppRegPolicy {
	case "open", "disabled":
	default:
		defaultAppRegPolicy = "disabled"
	}

	return &Config{
		DatabaseURL:                  strings.TrimSpace(os.Getenv("DATABASE_URL")),
		MasterKey:                    masterKey,
		HasMasterKey:                 hasMasterKey,
		SessionSecret:                sessKey,
		InternalSecret:               internalSecret,
		HeaderHMACSecret:             headerHMACSecret,
		PublicURL:                    publicURL,
		InternalURL:                  internalURL,
		ListenAddr:                   listenAddr,
		ExtraListenAddrs:             extraAddrs,
		AutoDockerBridge:             getEnvBool("CITADEL_AUTO_DOCKER_BRIDGE", false),
		ManifestsDir:                 strings.TrimSpace(os.Getenv("CITADEL_MANIFESTS_DIR")),
		WebAuthnRPID:                 rpID,
		WebAuthnOrigins:              origins,
		CORSExtraOrigins:             corsExtraOrigins,
		TrustedIPHeader:              trustedIPHeader,
		TrustedProxies:               trustedProxies,
		DevMode:                      devMode,
		BrandName:                    brandName,
		BrandMark:                    brandMark,
		BrandLogoURL:                 brandLogoURL,
		BrandFaviconURL:              brandFaviconURL,
		BrandSubtitle:                brandSubtitle,
		DefaultBackground:            defaultBg,
		BackgroundImageURL:           brandBgURL,
		AllowRegistration:            getEnvBool("CITADEL_ALLOW_REGISTRATION", false),
		AllowStandaloneRegistration:  getEnvBool("CITADEL_ALLOW_STANDALONE_REGISTRATION", false),
		DefaultAppLoginPolicy:        defaultAppLoginPolicy,
		DefaultAppRegistrationPolicy: defaultAppRegPolicy,
		MailProvider:            mailProvider,
		MailFrom:                getEnvOr("CITADEL_MAIL_FROM", fmt.Sprintf("%s <noreply@example.com>", brandName)),
		MailBrandName:           mailBrandName,
		ResendAPIKey:            resendKey,
		CFEmailAccountID:        cfEmailAccountID,
		CFEmailAPIToken:         cfEmailAPIToken,
		SMTPHost:                smtpHost,
		SMTPPort:                GetEnvInt("CITADEL_SMTP_PORT", 587),
		SMTPUser:                strings.TrimSpace(os.Getenv("CITADEL_SMTP_USER")),
		SMTPPass:                strings.TrimSpace(os.Getenv("CITADEL_SMTP_PASS")),
		EmailOTPTTLSeconds:      GetEnvInt("CITADEL_EMAIL_OTP_TTL_SECONDS", 600),
		EmailOTPCooldownSeconds: GetEnvInt("CITADEL_EMAIL_OTP_COOLDOWN_SECONDS", 60),
		TurnstileSiteKey:        strings.TrimSpace(os.Getenv("CITADEL_TURNSTILE_SITE_KEY")),
		TurnstileSecretKey:      strings.TrimSpace(os.Getenv("CITADEL_TURNSTILE_SECRET_KEY")),
		TurnstileHostnames:      turnstileHostnames,
		InitAdminEmail:          strings.TrimSpace(os.Getenv("CITADEL_ADMIN_EMAIL")),
		InitAdminName:           getEnvOr("CITADEL_ADMIN_NAME", fmt.Sprintf("%s Super Admin", brandName)),
		InitAdminPassword:       os.Getenv("CITADEL_ADMIN_PASSWORD"),
	}, nil
}

// ResolveListenAddrs returns deduplicated listen addresses combining ListenAddr,
// active Docker bridge interfaces (docker0 / br-*), and ExtraListenAddrs.
func (c *Config) ResolveListenAddrs() ([]string, error) {
	_, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid CITADEL_LISTEN_ADDR %q: %w", c.ListenAddr, err)
	}

	seen := make(map[string]struct{})
	var addrs []string
	add := func(addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		addrs = append(addrs, addr)
	}

	add(c.ListenAddr)

	if c.AutoDockerBridge {
		ifaces, err := net.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				if iface.Flags&net.FlagUp == 0 {
					continue
				}
				if iface.Name != "docker0" && !dockerBridgeNameRe.MatchString(iface.Name) {
					continue
				}
				ifAddrs, err := iface.Addrs()
				if err != nil {
					continue
				}
				for _, a := range ifAddrs {
					ipNet, ok := a.(*net.IPNet)
					if !ok || ipNet.IP == nil {
						continue
					}
					ip4 := ipNet.IP.To4()
					if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() || !ip4.IsPrivate() {
						continue
					}
					add(net.JoinHostPort(ip4.String(), port))
				}
			}
		}
	}

	for _, extra := range c.ExtraListenAddrs {
		add(extra)
	}
	return addrs, nil
}

// IsSecureCookie returns true when PublicURL uses HTTPS.
func (c *Config) IsSecureCookie() bool {
	return strings.HasPrefix(strings.ToLower(c.PublicURL), "https://")
}

// EffectiveBrandName returns the sanitized brand display name, defaulting to "Citadel".
func (c *Config) EffectiveBrandName() string {
	if c == nil {
		return "Citadel"
	}
	if name := sanitizeBrandText(c.BrandName, 40); name != "" {
		return name
	}
	return "Citadel"
}

// EffectiveMailBrandName returns the brand label for outbound emails, defaulting to EffectiveBrandName().
func (c *Config) EffectiveMailBrandName() string {
	if c != nil {
		if name := sanitizeBrandText(c.MailBrandName, 60); name != "" {
			return name
		}
	}
	return c.EffectiveBrandName()
}

// PublicHost parses and returns the host component of PublicURL.
func (c *Config) PublicHost() string {
	if c == nil {
		return ""
	}
	if u, err := url.Parse(strings.TrimSpace(c.PublicURL)); err == nil && u.Host != "" {
		return u.Host
	}
	return ""
}

// PublicBranding returns sanitized public white-label configuration for the SPA and downstream apps.
func (c *Config) PublicBranding() Branding {
	name := c.EffectiveBrandName()
	mark := ""
	logoURL := ""
	faviconURL := ""
	subtitle := "Single Sign-On Gate"
	rpID := ""
	baseURL := ""
	bgImageURL := ""
	defaultBg := "minimal"
	allowReg := false
	if c != nil {
		mark = sanitizeBrandText(c.BrandMark, 12)
		logoURL = SanitizeBrandLogoURL(c.BrandLogoURL)
		faviconURL = SanitizeBrandLogoURL(c.BrandFaviconURL)
		bgImageURL = SanitizeBrandLogoURL(c.BackgroundImageURL)
		defaultBg = SanitizeBackgroundPreset(c.DefaultBackground, bgImageURL != "")
		allowReg = c.AllowRegistration
		if sub := sanitizeBrandText(c.BrandSubtitle, 80); sub != "" {
			subtitle = sub
		}
		rpID = strings.TrimSpace(c.WebAuthnRPID)
		baseURL = strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	}
	iconURL := logoURL
	if iconURL == "" {
		if baseURL != "" {
			iconURL = baseURL + "/brand/icon.svg"
		} else {
			iconURL = "/brand/icon.svg"
		}
	}
	if faviconURL == "" {
		if baseURL != "" {
			faviconURL = baseURL + "/favicon.svg"
		} else {
			faviconURL = "/favicon.svg"
		}
	}
	return Branding{
		Name:               name,
		Mark:               mark,
		LogoURL:            logoURL,
		IconURL:            iconURL,
		FaviconURL:         faviconURL,
		Subtitle:           subtitle,
		PublicHost:         c.PublicHost(),
		WebAuthnRPID:       rpID,
		DefaultBackground:  defaultBg,
		BackgroundImageURL: bgImageURL,
		AllowRegistration:  allowReg,
	}
}

// SanitizeBackgroundPreset validates a background preset identifier.
// Defaults to "custom" when a valid custom background URL is configured and raw is empty,
// or "minimal" otherwise.
func SanitizeBackgroundPreset(raw string, hasCustomImage bool) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "minimal", "orbital", "aurora", "dotgrid", "mesh":
		return strings.ToLower(strings.TrimSpace(raw))
	case "custom":
		if hasCustomImage {
			return "custom"
		}
		return "minimal"
	case "":
		if hasCustomImage {
			return "custom"
		}
		return "minimal"
	default:
		return "minimal"
	}
}

// NormalizeOrigin validates and normalizes an Origin header value to lowercase
// "scheme://host", rejecting whitespace, control characters, userinfo, paths,
// queries, and fragments.
func NormalizeOrigin(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 256 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// IsTrustedProxy reports whether peerIP is allowed to supply forwarding headers.
// When TrustedProxies is unset, only loopback addresses (127.0.0.1/32, ::1/128) are trusted.
func (c *Config) IsTrustedProxy(peerIP net.IP) bool {
	if peerIP == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(peerIP)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if c == nil || len(c.TrustedProxies) == 0 {
		return addr.IsLoopback()
	}
	for _, p := range c.TrustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseTrustedProxies(raw string) []netip.Prefix {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		}
	}
	var out []netip.Prefix
	for _, item := range strings.Split(trimmed, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			out = append(out, netip.PrefixFrom(addr, bits))
		}
	}
	if len(out) == 0 {
		return []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("::1/128"),
		}
	}
	return out
}

// SanitizeBrandLogoURL allows only http://, https://, or single-leading-slash relative paths,
// rejecting control characters, whitespace, backslashes, userinfo, and CSS/HTML breaking characters.
func SanitizeBrandLogoURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return ""
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return ""
		}
		switch r {
		case '\'', '"', '(', ')', '\\', '<', '>', ';':
			return ""
		}
	}
	if strings.HasPrefix(s, "/") {
		if strings.HasPrefix(s, "//") {
			return ""
		}
		return s
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "https" || scheme == "http") && u.Host != "" {
		return u.String()
	}
	return ""
}

func sanitizeBrandText(raw string, maxRunes int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if maxRunes > 0 && count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func getEnvOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func GetEnvInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return v
}

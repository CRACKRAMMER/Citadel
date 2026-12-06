import { getCurrentResolvedLang } from "./i18n";

export interface User {
  id: string;
  email: string;
  name: string;
  global_role: "super_admin" | "admin" | "user";
  avatar_url?: string;
  disabled: boolean;
  legacy_source?: string;
  created_at: string;
  updated_at: string;
}

export interface AuthMeResponse {
  authenticated: boolean;
  csrf_token?: string;
  mfa_verified?: boolean;
  totp_enabled?: boolean;
  passkey_count?: number;
  user?: User;
  redirect_to?: string;
}

export interface LoginResponse {
  authenticated: boolean;
  mfa_required?: boolean;
  mfa_token?: string;
  csrf_token?: string;
  user?: User;
  redirect_to?: string;
}

export interface RoleDefinition {
  role: string;
  label: string;
  permissions: string[];
}

export interface LocalizedText {
  zh?: string;
  en?: string;
}

export interface AppPublicMeta {
  title?: LocalizedText;
  tag?: LocalizedText;
  description?: LocalizedText;
  accent?: "" | "blue" | "violet" | "teal" | "slate";
}

export interface AppDefinition {
  app_id: string;
  name: string;
  description: string;
  icon_url: string;
  public_url: string;
  api_origin: string;
  admin_path: string;
  upstream_url: string;
  health_url: string;
  login_policy: "open" | "grant_required" | "disabled";
  registration_policy: "open" | "disabled";
  legacy_token_passthrough: boolean;
  oauth_client_id: string;
  oauth_redirect_uris: string[];
  defined_roles: RoleDefinition[];
  public_visible?: boolean;
  public_sort_order?: number;
  public_meta?: AppPublicMeta;
  health_status: "healthy" | "unhealthy" | "unknown";
}

export interface AppDefaultsResponse {
  default_login_policy: AppDefinition["login_policy"];
  default_registration_policy: AppDefinition["registration_policy"];
  source: "config" | "database";
  can_edit: boolean;
}

export interface LauncherApp extends AppDefinition {
  allow_login: boolean;
  allow_admin: boolean;
  app_role: string;
  permissions: string[];
}

export interface UserAppGrant {
  user_id: string;
  app_id: string;
  allow_login: boolean;
  allow_admin: boolean;
  app_role: string;
  custom_permissions: string[];
  updated_at?: string;
}

export interface AdminUser extends User {
  totp_enabled: boolean;
  passkey_count: number;
  grants: Record<string, UserAppGrant>;
}

export interface PasskeySummary {
  id: string;
  label: string;
  sign_count: number;
  last_used_at?: string;
  created_at: string;
}

export interface SessionSummary {
  id: string;
  user_agent: string;
  ip_hash: string;
  mfa_verified: boolean;
  expires_at: string;
  last_seen_at: string;
  created_at: string;
  current: boolean;
}

export interface PATSummary {
  id: string;
  name: string;
  token_prefix: string;
  allowed_apps: string[];
  scopes: string[];
  expires_at?: string;
  last_used_at?: string;
  revoked_at?: string;
  created_at: string;
}

export interface AuditLogItem {
  id: string;
  actor_id?: string;
  actor_email?: string;
  action: string;
  target_app_id?: string;
  target_user_id?: string;
  ip_hash?: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface TurnstileConfig {
  enabled: boolean;
  site_key: string;
}

export interface RegisterContextResponse {
  allow_registration: boolean;
  allowed: boolean;
  reason?: string;
  mailer_configured: boolean;
  turnstile: TurnstileConfig;
  app?: {
    app_id: string;
    name: string;
    icon_url?: string;
    public_url?: string;
    login_policy: "open" | "grant_required" | "disabled";
    registration_policy: "open" | "disabled";
  };
  rd?: string;
  otp_ttl_seconds: number;
  otp_cooldown_seconds: number;
}

export interface PasswordResetContextResponse {
  mailer_configured: boolean;
  turnstile: TurnstileConfig;
  otp_ttl_seconds: number;
  otp_cooldown_seconds: number;
}

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let csrfToken = "";

export function setCsrfToken(token: string | undefined): void {
  if (typeof token === "string") {
    csrfToken = token;
  }
}

export function clearCsrfToken(): void {
  csrfToken = "";
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (!headers.has("X-Citadel-Lang")) {
    headers.set("X-Citadel-Lang", getCurrentResolvedLang());
  }
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS" && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }

  const res = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: "same-origin"
  });

  const text = await res.text();
  let parsed: Record<string, unknown> | null = null;
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    if (res.status === 401) {
      clearCsrfToken();
    }
    const code =
      (parsed && typeof parsed.error === "string" && parsed.error) || `http_${res.status}`;
    const message =
      (parsed && typeof parsed.message === "string" && parsed.message) ||
      `请求失败 (${res.status})`;
    throw new ApiError(res.status, code, message);
  }

  return (parsed ?? {}) as T;
}

export const LOGOUT_BROADCAST_KEY = "citadel.logout_at";

export const api = {
  async me(rd?: string): Promise<AuthMeResponse> {
    const query = rd ? `?rd=${encodeURIComponent(rd)}` : "";
    const data = await request<AuthMeResponse>(`/api/v1/auth/me${query}`);
    if (data.authenticated && data.csrf_token) {
      setCsrfToken(data.csrf_token);
    } else if (!data.authenticated) {
      clearCsrfToken();
    }
    return data;
  },

  async login(email: string, password: string, rd: string): Promise<LoginResponse> {
    const data = await request<LoginResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password, rd })
    });
    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    return data;
  },

  async verifyMFA(mfaToken: string, code: string, rd: string): Promise<LoginResponse> {
    const data = await request<LoginResponse>("/api/v1/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ mfa_token: mfaToken, code, rd })
    });
    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    return data;
  },

  passkeyLoginBegin(): Promise<{
    ceremony_id: string;
    options: { publicKey: Record<string, unknown> };
  }> {
    return request("/api/v1/auth/passkey/login/begin", {
      method: "POST",
      body: JSON.stringify({})
    });
  },

  async passkeyLoginFinish(
    ceremonyId: string,
    credential: Record<string, unknown>,
    rd: string
  ): Promise<LoginResponse> {
    const data = await request<LoginResponse>("/api/v1/auth/passkey/login/finish", {
      method: "POST",
      body: JSON.stringify({ ceremony_id: ceremonyId, credential, rd })
    });
    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    return data;
  },

  async logout(): Promise<void> {
    try {
      await request("/api/v1/auth/logout", { method: "POST", body: JSON.stringify({}) });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403 && err.code === "csrf_failed") {
        const refreshed = await this.me();
        if (refreshed.authenticated) {
          await request("/api/v1/auth/logout", { method: "POST", body: JSON.stringify({}) });
        }
      } else if (!(err instanceof ApiError && err.status === 401)) {
        throw err;
      }
    }
    clearCsrfToken();
    try {
      localStorage.setItem(LOGOUT_BROADCAST_KEY, String(Date.now()));
    } catch {
      // ignore storage failure
    }
  },

  launcher(): Promise<{ apps: LauncherApp[] }> {
    return request("/api/v1/launcher");
  },

  adminListUsers(): Promise<{ users: AdminUser[] }> {
    return request("/api/v1/admin/users");
  },

  adminCreateUser(payload: {
    email: string;
    name: string;
    password: string;
    global_role: User["global_role"];
  }): Promise<{ user: User }> {
    return request("/api/v1/admin/users", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  adminUpdateUser(
    id: string,
    payload: { name?: string; global_role?: User["global_role"]; disabled?: boolean }
  ): Promise<{ user: User }> {
    return request(`/api/v1/admin/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload)
    });
  },

  adminResetPassword(
    id: string,
    password?: string
  ): Promise<{ ok: boolean; temporary_password?: string }> {
    return request(`/api/v1/admin/users/${encodeURIComponent(id)}/reset-password`, {
      method: "POST",
      body: JSON.stringify(password ? { password } : {})
    });
  },

  adminPutUserGrant(
    id: string,
    appId: string,
    payload: {
      allow_login: boolean;
      allow_admin: boolean;
      app_role: string;
      custom_permissions: string[];
    }
  ): Promise<{ grant: UserAppGrant }> {
    return request(
      `/api/v1/admin/users/${encodeURIComponent(id)}/grants/${encodeURIComponent(appId)}`,
      {
        method: "PUT",
        body: JSON.stringify(payload)
      }
    );
  },

  adminListApps(): Promise<{ apps: AppDefinition[] }> {
    return request("/api/v1/admin/apps");
  },

  adminGetAppDefaults(): Promise<AppDefaultsResponse> {
    return request("/api/v1/admin/settings/app-defaults");
  },

  adminUpdateAppDefaults(payload: {
    default_login_policy?: AppDefinition["login_policy"];
    default_registration_policy?: AppDefinition["registration_policy"];
  }): Promise<AppDefaultsResponse> {
    return request("/api/v1/admin/settings/app-defaults", {
      method: "PUT",
      body: JSON.stringify(payload)
    });
  },

  adminUpdateAppPolicy(
    appId: string,
    payload: {
      login_policy?: AppDefinition["login_policy"];
      registration_policy?: AppDefinition["registration_policy"];
    }
  ): Promise<{ app: AppDefinition }> {
    return request(`/api/v1/admin/apps/${encodeURIComponent(appId)}/policy`, {
      method: "PATCH",
      body: JSON.stringify(payload)
    });
  },

  adminUpdateAppPortal(
    appId: string,
    payload: {
      public_visible?: boolean;
      public_sort_order?: number;
      public_meta?: AppPublicMeta;
    }
  ): Promise<{ app: AppDefinition }> {
    return request(`/api/v1/admin/apps/${encodeURIComponent(appId)}/portal`, {
      method: "PATCH",
      body: JSON.stringify(payload)
    });
  },

  registerContext(params: { clientId?: string; rd?: string }): Promise<RegisterContextResponse> {
    const q = new URLSearchParams();
    if (params.clientId) q.set("client_id", params.clientId);
    if (params.rd) q.set("rd", params.rd);
    const qs = q.toString();
    return request(`/api/v1/auth/register/context${qs ? `?${qs}` : ""}`);
  },

  registerSendCode(payload: {
    email: string;
    client_id?: string;
    rd?: string;
    turnstile_token?: string;
  }): Promise<{ sent: boolean; expires_in_seconds: number; cooldown_seconds: number }> {
    return request("/api/v1/auth/register/send-code", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  async registerVerify(payload: {
    email: string;
    code: string;
    name: string;
    password: string;
    client_id?: string;
    rd?: string;
  }): Promise<LoginResponse> {
    const data = await request<LoginResponse>("/api/v1/auth/register/verify", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    if (data.csrf_token) setCsrfToken(data.csrf_token);
    return data;
  },

  passwordResetContext(): Promise<PasswordResetContextResponse> {
    return request("/api/v1/auth/password-reset/context");
  },

  passwordResetSendCode(payload: {
    email: string;
    turnstile_token?: string;
  }): Promise<{ sent: boolean; expires_in_seconds: number; cooldown_seconds: number }> {
    return request("/api/v1/auth/password-reset/send-code", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  passwordResetConfirm(payload: {
    email: string;
    code: string;
    new_password: string;
  }): Promise<{ reset: boolean }> {
    return request("/api/v1/auth/password-reset/confirm", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  adminAuditLogs(params: {
    action?: string;
    app_id?: string;
    q?: string;
    limit?: number;
    offset?: number;
  }): Promise<{ items: AuditLogItem[]; total: number; limit: number; offset: number }> {
    const sp = new URLSearchParams();
    if (params.action) sp.set("action", params.action);
    if (params.app_id) sp.set("app_id", params.app_id);
    if (params.q) sp.set("q", params.q);
    if (params.limit !== undefined) sp.set("limit", String(params.limit));
    if (params.offset !== undefined) sp.set("offset", String(params.offset));
    return request(`/api/v1/admin/audit-logs?${sp.toString()}`);
  },

  async securityChangePassword(
    currentPassword: string,
    newPassword: string
  ): Promise<{ ok: boolean; csrf_token?: string }> {
    const data = await request<{ ok: boolean; csrf_token?: string }>("/api/v1/security/password", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword })
    });
    if (data.csrf_token) {
      setCsrfToken(data.csrf_token);
    }
    return data;
  },

  securitySetupTOTP(password: string): Promise<{
    secret: string;
    otpauth_url: string;
    qr_data_url: string;
    recovery_codes: string[];
  }> {
    return request("/api/v1/security/totp/setup", {
      method: "POST",
      body: JSON.stringify({ password })
    });
  },

  securityEnableTOTP(code: string): Promise<{ ok: boolean }> {
    return request("/api/v1/security/totp/enable", {
      method: "POST",
      body: JSON.stringify({ code })
    });
  },

  securityRegenerateRecoveryCodes(payload: {
    password: string;
    code: string;
  }): Promise<{ recovery_codes: string[] }> {
    return request("/api/v1/security/totp/recovery-codes", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  securityDisableTOTP(payload: { password: string; code: string }): Promise<{ ok: boolean }> {
    return request("/api/v1/security/totp/disable", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  securityListPasskeys(): Promise<{ passkeys: PasskeySummary[] }> {
    return request("/api/v1/security/passkeys");
  },

  securityRegisterPasskeyBegin(
    label: string,
    password: string
  ): Promise<{
    ceremony_id: string;
    options: { publicKey: Record<string, unknown> };
  }> {
    return request("/api/v1/security/passkeys/register/begin", {
      method: "POST",
      body: JSON.stringify({ label, password })
    });
  },

  securityRegisterPasskeyFinish(
    ceremonyId: string,
    credential: Record<string, unknown>
  ): Promise<{ passkey: PasskeySummary }> {
    return request("/api/v1/security/passkeys/register/finish", {
      method: "POST",
      body: JSON.stringify({ ceremony_id: ceremonyId, credential })
    });
  },

  securityDeletePasskey(id: string, password: string): Promise<{ ok: boolean }> {
    return request(`/api/v1/security/passkeys/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ password })
    });
  },

  securityListSessions(): Promise<{ sessions: SessionSummary[] }> {
    return request("/api/v1/security/sessions");
  },

  securityRevokeSession(id: string): Promise<{ ok: boolean }> {
    return request(`/api/v1/security/sessions/${encodeURIComponent(id)}`, {
      method: "DELETE"
    });
  },

  securityRevokeOtherSessions(): Promise<{ ok: boolean }> {
    return request("/api/v1/security/sessions/revoke-others", {
      method: "POST",
      body: JSON.stringify({})
    });
  },

  securityListPATs(): Promise<{ pats: PATSummary[] }> {
    return request("/api/v1/security/pats");
  },

  securityCreatePAT(payload: {
    name: string;
    allowed_apps: string[];
    scopes: string[];
    expires_in_days?: number;
    password: string;
  }): Promise<{ pat: PATSummary; plain_token: string }> {
    return request("/api/v1/security/pats", {
      method: "POST",
      body: JSON.stringify(payload)
    });
  },

  securityRevokePAT(id: string): Promise<{ ok: boolean }> {
    return request(`/api/v1/security/pats/${encodeURIComponent(id)}`, {
      method: "DELETE"
    });
  }
};

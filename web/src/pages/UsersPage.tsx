import { useEffect, useId, useState, type FormEvent } from "react";
import { Check, Copy, KeyRound, Plus, RefreshCw, Shield, UserPlus } from "lucide-react";
import {
  api,
  type AdminUser,
  type AppDefinition,
  type AuthMeResponse,
  type User,
  type UserAppGrant
} from "../lib/api";
import { ModalDialog } from "../components/ModalDialog";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";

interface UsersPageProps {
  me: AuthMeResponse;
}

export function UsersPage({ me }: UsersPageProps) {
  const branding = useBranding();
  const { t, localizeError } = useI18n();
  const [users, setUsers] = useState<AdminUser[]>([]);
  const [apps, setApps] = useState<AppDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create User modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<User["global_role"]>("user");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  // Reset password modal
  const [resetTarget, setResetTarget] = useState<AdminUser | null>(null);
  const [resetPasswordInput, setResetPasswordInput] = useState("");
  const [resetResultTemp, setResetResultTemp] = useState<string | null>(null);
  const [resetting, setResetting] = useState(false);
  const [resetError, setResetError] = useState<string | null>(null);
  const [copiedTemp, setCopiedTemp] = useState(false);

  // App Grant Matrix modal
  const [grantUser, setGrantUser] = useState<AdminUser | null>(null);
  const [grantDrafts, setGrantDrafts] = useState<
    Record<
      string,
      {
        allow_login: boolean;
        allow_admin: boolean;
        app_role: string;
        custom_permissions_text: string;
      }
    >
  >({});
  const [savingGrantAppId, setSavingGrantAppId] = useState<string | null>(null);

  const tableHeadingId = useId();
  const isSuperAdmin = me.user?.global_role === "super_admin";

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [usersRes, appsRes] = await Promise.all([
        api.adminListUsers(),
        api.adminListApps()
      ]);
      setUsers(usersRes.users ?? []);
      setApps(appsRes.apps ?? []);
    } catch (err) {
      setError(localizeError(err, "users.errLoad"));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setCreateError(null);
    setError(null);
    try {
      await api.adminCreateUser({
        email: newEmail.trim(),
        name: newName.trim(),
        password: newPassword,
        global_role: newRole
      });
      setCreateOpen(false);
      setCreateError(null);
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setNewRole("user");
      setNotice(t("users.createdNotice"));
      await loadData();
    } catch (err) {
      setCreateError(localizeError(err, "users.errCreate", { brand: branding.name }));
    } finally {
      setCreating(false);
    }
  };

  const handleToggleDisabled = async (user: AdminUser) => {
    setError(null);
    setNotice(null);
    try {
      await api.adminUpdateUser(user.id, { disabled: !user.disabled });
      setNotice(
        user.disabled
          ? t("users.enabledNotice", { email: user.email })
          : t("users.disabledNotice", { email: user.email })
      );
      await loadData();
    } catch (err) {
      setError(localizeError(err, "users.errStatus"));
    }
  };

  const handleRoleChange = async (user: AdminUser, role: User["global_role"]) => {
    setError(null);
    setNotice(null);
    try {
      await api.adminUpdateUser(user.id, { global_role: role });
      setNotice(t("users.roleUpdatedNotice", { email: user.email, role }));
      await loadData();
    } catch (err) {
      setError(localizeError(err, "users.errRole"));
    }
  };

  const handleOpenReset = (user: AdminUser) => {
    setResetTarget(user);
    setResetPasswordInput("");
    setResetResultTemp(null);
    setResetError(null);
    setCopiedTemp(false);
  };

  const handleResetPasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setResetting(true);
    setResetError(null);
    setError(null);
    try {
      const res = await api.adminResetPassword(
        resetTarget.id,
        resetPasswordInput.trim() === "" ? undefined : resetPasswordInput
      );
      if (res.temporary_password) {
        setResetResultTemp(res.temporary_password);
      } else {
        setResetTarget(null);
        setNotice(t("users.pwResetNotice", { email: resetTarget.email }));
      }
    } catch (err) {
      setResetError(localizeError(err, "users.errReset"));
    } finally {
      setResetting(false);
    }
  };

  const openGrantMatrix = (user: AdminUser) => {
    const drafts: typeof grantDrafts = {};
    for (const app of apps) {
      const existing: UserAppGrant | undefined = user.grants?.[app.app_id];
      const defaultRole =
        existing?.app_role || app.defined_roles?.[app.defined_roles.length - 1]?.role || "viewer";
      drafts[app.app_id] = {
        allow_login: existing ? existing.allow_login : false,
        allow_admin: existing ? existing.allow_admin : false,
        app_role: defaultRole,
        custom_permissions_text: (existing?.custom_permissions ?? []).join(", ")
      };
    }
    setGrantDrafts(drafts);
    setGrantUser(user);
  };

  const handleSaveAppGrant = async (app: AppDefinition) => {
    if (!grantUser) return;
    const draft = grantDrafts[app.app_id];
    if (!draft) return;

    setSavingGrantAppId(app.app_id);
    setError(null);
    try {
      const customPerms = draft.custom_permissions_text
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.adminPutUserGrant(grantUser.id, app.app_id, {
        allow_login: draft.allow_login,
        allow_admin: draft.allow_admin,
        app_role: draft.app_role,
        custom_permissions: customPerms
      });

      setUsers((prev) =>
        prev.map((u) =>
          u.id === grantUser.id
            ? {
                ...u,
                grants: {
                  ...(u.grants ?? {}),
                  [app.app_id]: res.grant
                }
              }
            : u
        )
      );
      setGrantUser((prev) =>
        prev
          ? {
              ...prev,
              grants: {
                ...(prev.grants ?? {}),
                [app.app_id]: res.grant
              }
            }
          : null
      );
      setNotice(t("users.grantSavedNotice", { email: grantUser.email, app: app.name }));
    } catch (err) {
      setError(localizeError(err, "users.errGrant"));
    } finally {
      setSavingGrantAppId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 id={tableHeadingId} className="text-2xl font-semibold tracking-tight">
            {t("users.title")}
          </h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
            {t("users.subtitle")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
            className="citadel-btn-secondary"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
            <span>{t("common.refresh")}</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setCreateError(null);
              setCreateOpen(true);
            }}
            className="citadel-btn-primary"
          >
            <UserPlus className="h-4 w-4" />
            <span>{t("users.createBtn")}</span>
          </button>
        </div>
      </div>

      {error && (
        <div
          className="surface-card p-4 text-sm"
          style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
        >
          {error}
        </div>
      )}

      {notice && (
        <div
          className="surface-card flex items-center gap-2 p-3.5 text-sm"
          style={{ backgroundColor: "var(--success-soft)", color: "var(--success)" }}
        >
          <Check className="h-4 w-4" />
          <span>{notice}</span>
        </div>
      )}

      <div
        tabIndex={0}
        role="region"
        aria-labelledby={tableHeadingId}
        className="table-wrapper"
        style={{
          ["--label-2" as string]: `"${t("users.colGlobalRole")}"`,
          ["--label-3" as string]: `"${t("users.labelAuth")}"`,
          ["--label-4" as string]: `"${t("users.colGrants")}"`,
          ["--label-5" as string]: `"${t("users.labelStatus")}"`,
          ["--label-6" as string]: `"${t("users.colActions")}"`
        }}
      >
        <table className="citadel-table">
          <thead>
            <tr>
              <th scope="col">{t("users.colUser")}</th>
              <th scope="col">{t("users.colGlobalRole")}</th>
              <th scope="col">{t("users.colCreds")}</th>
              <th scope="col">{t("users.colGrants")}</th>
              <th scope="col">{t("users.colStatus")}</th>
              <th scope="col">{t("users.colActions")}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} className="text-center py-8" style={{ color: "var(--text-secondary)" }}>
                  {t("users.loading")}
                </td>
              </tr>
            ) : users.length === 0 ? (
              <tr>
                <td colSpan={6} className="text-center py-8" style={{ color: "var(--text-secondary)" }}>
                  {t("users.empty")}
                </td>
              </tr>
            ) : (
              users.map((u) => {
                const isSelf = u.id === me.user?.id;
                return (
                  <tr key={u.id}>
                    <th scope="row">
                      <div className="font-medium">{u.name || u.email}</div>
                      <div className="font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
                        {u.email}
                      </div>
                      {u.legacy_source && (
                        <span
                          className="mt-1 inline-block rounded px-1.5 py-0.5 font-mono text-[10px]"
                          style={{
                            backgroundColor: "var(--bg-surface-muted)",
                            color: "var(--text-secondary)"
                          }}
                        >
                          from {u.legacy_source}
                        </span>
                      )}
                    </th>
                    <td>
                      {isSuperAdmin && !isSelf ? (
                        <select
                          aria-label={t("users.roleAria", { email: u.email })}
                          value={u.global_role}
                          onChange={(e) =>
                            void handleRoleChange(u, e.target.value as User["global_role"])
                          }
                          className="citadel-input w-auto py-1 text-xs font-mono"
                        >
                          <option value="super_admin">super_admin</option>
                          <option value="admin">admin</option>
                          <option value="user">user</option>
                        </select>
                      ) : (
                        <span
                          className="rounded px-2 py-0.5 font-mono text-xs"
                          style={{
                            backgroundColor: "var(--accent-soft)",
                            color: "var(--accent-text)"
                          }}
                        >
                          {u.global_role}
                        </span>
                      )}
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1.5 text-xs">
                        <span
                          className="rounded px-1.5 py-0.5"
                          style={{
                            backgroundColor: u.totp_enabled
                              ? "var(--success-soft)"
                              : "var(--bg-surface-muted)",
                            color: u.totp_enabled ? "var(--success)" : "var(--text-secondary)"
                          }}
                        >
                          {u.totp_enabled ? "TOTP" : t("users.noTotp")}
                        </span>
                        <span
                          className="rounded px-1.5 py-0.5 font-mono"
                          style={{
                            backgroundColor:
                              u.passkey_count > 0
                                ? "var(--success-soft)"
                                : "var(--bg-surface-muted)",
                            color: u.passkey_count > 0 ? "var(--success)" : "var(--text-secondary)"
                          }}
                        >
                          Passkeys: {u.passkey_count}
                        </span>
                      </div>
                    </td>
                    <td>
                      {u.global_role === "super_admin" ? (
                        <span
                          className="inline-flex items-center gap-1 text-xs font-medium"
                          style={{ color: "var(--accent-text)" }}
                        >
                          <Shield className="h-3.5 w-3.5" />
                          <span>{t("users.superAllApps")}</span>
                        </span>
                      ) : (
                        <div className="flex flex-wrap gap-1.5">
                          {apps.map((app) => {
                            const g = u.grants?.[app.app_id];
                            const hasAccess = g?.allow_login || g?.allow_admin;
                            return (
                              <span
                                key={app.app_id}
                                className="rounded px-1.5 py-0.5 font-mono text-[11px]"
                                style={{
                                  backgroundColor: hasAccess
                                    ? "var(--accent-soft)"
                                    : "var(--bg-surface-muted)",
                                  color: hasAccess
                                    ? "var(--accent-text)"
                                    : "var(--text-secondary)"
                                }}
                              >
                                {app.app_id}:
                                {g?.allow_admin
                                  ? `admin(${g.app_role})`
                                  : g?.allow_login
                                    ? g.app_role
                                    : "deny"}
                              </span>
                            );
                          })}
                        </div>
                      )}
                    </td>
                    <td>
                      <span
                        className="rounded-full px-2 py-0.5 text-xs font-medium"
                        style={{
                          backgroundColor: u.disabled
                            ? "var(--danger-soft)"
                            : "var(--success-soft)",
                          color: u.disabled ? "var(--danger)" : "var(--success)"
                        }}
                      >
                        {u.disabled ? t("users.statusDisabled") : t("users.statusActive")}
                      </span>
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1.5">
                        {(isSuperAdmin || (!isSelf && u.global_role === "user")) && (
                          <>
                            <button
                              type="button"
                              onClick={() => openGrantMatrix(u)}
                              className="citadel-btn-secondary px-2.5 py-1 text-xs"
                            >
                              {t("users.actionGrants")}
                            </button>
                            {!isSelf && (
                              <button
                                type="button"
                                onClick={() => handleOpenReset(u)}
                                className="citadel-btn-secondary px-2.5 py-1 text-xs"
                              >
                                <KeyRound className="h-3 w-3" />
                                <span>{t("users.actionResetPw")}</span>
                              </button>
                            )}
                            {!isSelf && (
                              <button
                                type="button"
                                onClick={() => void handleToggleDisabled(u)}
                                className={
                                  u.disabled
                                    ? "citadel-btn-secondary px-2.5 py-1 text-xs"
                                    : "citadel-btn-danger px-2.5 py-1 text-xs"
                                }
                              >
                                {u.disabled ? t("users.actionEnable") : t("users.actionDisable")}
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Create User Dialog */}
      <ModalDialog
        open={createOpen}
        onClose={() => {
          setCreateOpen(false);
          setNewPassword("");
          setCreateError(null);
        }}
        title={t("users.createDialogTitle", { brand: branding.name })}
        subtitle={t("users.createDialogSubtitle")}
      >
        <form onSubmit={handleCreateUser} className="space-y-4">
          {createError && (
            <div
              role="alert"
              className="rounded-lg p-3 text-xs"
              style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
            >
              {createError}
            </div>
          )}
          <div>
            <label htmlFor="create-email" className="mb-1 block text-xs font-medium">
              {t("users.fieldEmail")}
            </label>
            <input
              id="create-email"
              type="email"
              required
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="user@example.com"
              className="citadel-input"
            />
          </div>
          <div>
            <label htmlFor="create-name" className="mb-1 block text-xs font-medium">
              {t("users.fieldName")}
            </label>
            <input
              id="create-name"
              type="text"
              required
              maxLength={80}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={t("users.fieldNamePlaceholder")}
              className="citadel-input"
            />
          </div>
          <div>
            <label htmlFor="create-password" className="mb-1 block text-xs font-medium">
              {t("users.fieldInitPw")}
            </label>
            <input
              id="create-password"
              type="password"
              minLength={8}
              maxLength={128}
              required
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="citadel-input"
            />
          </div>
          <div>
            <label htmlFor="create-role" className="mb-1 block text-xs font-medium">
              {t("users.fieldRole")}
            </label>
            <select
              id="create-role"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as User["global_role"])}
              className="citadel-input"
            >
              <option value="user">{t("users.roleOptUser")}</option>
              {isSuperAdmin && (
                <option value="admin">{t("users.roleOptAdmin", { brand: branding.name })}</option>
              )}
              {isSuperAdmin && <option value="super_admin">{t("users.roleOptSuper")}</option>}
            </select>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => {
                setCreateOpen(false);
                setNewPassword("");
                setCreateError(null);
              }}
              className="citadel-btn-secondary"
            >
              {t("common.cancel")}
            </button>
            <button type="submit" disabled={creating} className="citadel-btn-primary">
              <Plus className="h-4 w-4" />
              <span>{creating ? t("users.creating") : t("users.createSubmit")}</span>
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Reset Password Dialog */}
      <ModalDialog
        open={Boolean(resetTarget)}
        onClose={() => {
          setResetTarget(null);
          setResetPasswordInput("");
          setResetResultTemp(null);
          setResetError(null);
          setCopiedTemp(false);
        }}
        title={t("users.resetDialogTitle", { email: resetTarget?.email ?? "" })}
        subtitle={t("users.resetDialogSubtitle")}
      >
        {resetResultTemp ? (
          <div className="space-y-4">
            <p className="text-sm">{t("users.resetTempLead")}</p>
            <div className="surface-muted flex items-center justify-between gap-3 p-3">
              <code className="font-mono text-sm break-all">{resetResultTemp}</code>
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(resetResultTemp);
                  setCopiedTemp(true);
                }}
                className="citadel-btn-secondary shrink-0 px-2.5 py-1 text-xs"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>{copiedTemp ? t("common.copied") : t("common.copy")}</span>
              </button>
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => {
                  setResetTarget(null);
                  setResetPasswordInput("");
                  setResetResultTemp(null);
                  setCopiedTemp(false);
                }}
                className="citadel-btn-primary"
              >
                {t("common.done")}
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleResetPasswordSubmit} className="space-y-4">
            {resetError && (
              <div
                role="alert"
                className="rounded-lg p-3 text-xs"
                style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
              >
                {resetError}
              </div>
            )}
            <div>
              <label htmlFor="reset-pw-input" className="mb-1 block text-xs font-medium">
                {t("users.resetInputLabel")}
              </label>
              <input
                id="reset-pw-input"
                type="password"
                minLength={8}
                maxLength={128}
                value={resetPasswordInput}
                onChange={(e) => setResetPasswordInput(e.target.value)}
                placeholder={t("users.resetInputPlaceholder")}
                className="citadel-input"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setResetTarget(null);
                  setResetPasswordInput("");
                  setResetError(null);
                }}
                className="citadel-btn-secondary"
              >
                {t("common.cancel")}
              </button>
              <button type="submit" disabled={resetting} className="citadel-btn-primary">
                {resetting ? t("users.resetting") : t("users.resetSubmit")}
              </button>
            </div>
          </form>
        )}
      </ModalDialog>

      {/* Visual App Grant Matrix Dialog */}
      <ModalDialog
        open={Boolean(grantUser)}
        onClose={() => setGrantUser(null)}
        wide
        title={t("users.grantDialogTitle", { name: grantUser?.name || grantUser?.email || "" })}
        subtitle={t("users.grantDialogSubtitle")}
      >
        {grantUser && (
          <div className="space-y-4">
            {grantUser.global_role === "super_admin" && (
              <div
                className="rounded-lg p-3 text-xs"
                style={{ backgroundColor: "var(--accent-soft)", color: "var(--accent-text)" }}
              >
                {t("users.grantSuperNote")}
              </div>
            )}

            {apps.map((app) => {
              const draft = grantDrafts[app.app_id] ?? {
                allow_login: false,
                allow_admin: false,
                app_role: app.defined_roles?.[0]?.role ?? "viewer",
                custom_permissions_text: ""
              };
              const selectedRoleDef = app.defined_roles?.find((r) => r.role === draft.app_role);

              return (
                <div key={app.app_id} className="surface-muted p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-sm">{app.name}</span>
                        <span className="font-mono text-xs" style={{ color: "var(--text-secondary)" }}>
                          {app.app_id}
                        </span>
                      </div>
                      <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                        {t("users.grantDefaultPolicy")}
                        <span className="font-mono">{app.login_policy}</span>
                        {app.admin_path && (
                          <>
                            {" "}· {t("users.grantAdminPath")}
                            <span className="font-mono">{app.admin_path}</span>
                          </>
                        )}
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={savingGrantAppId === app.app_id}
                      onClick={() => void handleSaveAppGrant(app)}
                      className="citadel-btn-primary px-3 py-1.5 text-xs"
                    >
                      <Check className="h-3.5 w-3.5" />
                      <span>
                        {savingGrantAppId === app.app_id
                          ? t("users.grantSaving")
                          : t("users.grantSave")}
                      </span>
                    </button>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-3">
                    <label
                      className="flex cursor-pointer items-center justify-between rounded-lg p-2.5 text-xs"
                      style={{
                        backgroundColor: "var(--bg-surface)",
                        border: "1px solid var(--border-subtle)"
                      }}
                    >
                      <span>{t("users.grantAllowLogin")}</span>
                      <input
                        type="checkbox"
                        checked={draft.allow_login}
                        onChange={(e) =>
                          setGrantDrafts((prev) => ({
                            ...prev,
                            [app.app_id]: {
                              ...draft,
                              allow_login: e.target.checked,
                              allow_admin: e.target.checked ? draft.allow_admin : false
                            }
                          }))
                        }
                        className="h-4 w-4 accent-blue-600"
                      />
                    </label>

                    <label
                      className={`flex items-center justify-between rounded-lg p-2.5 text-xs ${isSuperAdmin ? "cursor-pointer" : "cursor-not-allowed opacity-60"}`}
                      style={{
                        backgroundColor: "var(--bg-surface)",
                        border: "1px solid var(--border-subtle)"
                      }}
                    >
                      <span>{t("users.grantAllowAdmin")}</span>
                      <input
                        type="checkbox"
                        checked={draft.allow_admin}
                        disabled={!isSuperAdmin}
                        onChange={(e) =>
                          setGrantDrafts((prev) => ({
                            ...prev,
                            [app.app_id]: {
                              ...draft,
                              allow_admin: e.target.checked,
                              allow_login: e.target.checked ? true : draft.allow_login
                            }
                          }))
                        }
                        className="h-4 w-4 accent-blue-600"
                      />
                    </label>

                    <div>
                      <label className="mb-1 block text-[11px]" style={{ color: "var(--text-secondary)" }}>
                        {t("users.grantAppRole")}
                      </label>
                      <select
                        value={draft.app_role}
                        onChange={(e) =>
                          setGrantDrafts((prev) => ({
                            ...prev,
                            [app.app_id]: { ...draft, app_role: e.target.value }
                          }))
                        }
                        className="citadel-input py-1.5 text-xs"
                      >
                        {(app.defined_roles ?? []).map((r) => (
                          <option key={r.role} value={r.role}>
                            {r.label} ({r.role})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {selectedRoleDef && selectedRoleDef.permissions?.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <span style={{ color: "var(--text-secondary)" }}>
                        {t("users.grantPresetPerms")}
                      </span>
                      {selectedRoleDef.permissions.map((perm) => (
                        <span
                          key={perm}
                          className="rounded px-1.5 py-0.5 font-mono text-[11px]"
                          style={{
                            backgroundColor: "var(--accent-soft)",
                            color: "var(--accent-text)"
                          }}
                        >
                          {perm}
                        </span>
                      ))}
                    </div>
                  )}

                  <div>
                    <label
                      className="mb-1 block text-[11px]"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      {t("users.grantCustomPermsLabel")}
                    </label>
                    <input
                      type="text"
                      value={draft.custom_permissions_text}
                      onChange={(e) =>
                        setGrantDrafts((prev) => ({
                          ...prev,
                          [app.app_id]: { ...draft, custom_permissions_text: e.target.value }
                        }))
                      }
                      placeholder={t("users.grantCustomPermsPlaceholder")}
                      className="citadel-input py-1.5 font-mono text-xs"
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </ModalDialog>
    </div>
  );
}

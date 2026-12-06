import { useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  Globe,
  RefreshCw,
  Save,
  ShieldCheck,
  SlidersHorizontal
} from "lucide-react";
import {
  api,
  type AppDefaultsResponse,
  type AppDefinition,
  type AppPublicMeta
} from "../lib/api";
import { useBranding } from "../lib/branding";
import { useI18n } from "../lib/i18n";

interface PortalDraft {
  public_visible: boolean;
  public_sort_order: string;
  accent: "" | "blue" | "violet" | "teal" | "slate";
  title_zh: string;
  title_en: string;
  tag_zh: string;
  tag_en: string;
  desc_zh: string;
  desc_en: string;
}

function buildPortalDraft(app: AppDefinition): PortalDraft {
  const m = app.public_meta ?? {};
  return {
    public_visible: app.public_visible !== false,
    public_sort_order: String(app.public_sort_order ?? 0),
    accent: m.accent ?? "",
    title_zh: m.title?.zh ?? "",
    title_en: m.title?.en ?? "",
    tag_zh: m.tag?.zh ?? "",
    tag_en: m.tag?.en ?? "",
    desc_zh: m.description?.zh ?? "",
    desc_en: m.description?.en ?? ""
  };
}

export function AppsPage() {
  const branding = useBranding();
  const { t, localizeError } = useI18n();
  const [apps, setApps] = useState<AppDefinition[]>([]);
  const [appDefaults, setAppDefaults] = useState<AppDefaultsResponse | null>(null);
  const [portalDrafts, setPortalDrafts] = useState<Record<string, PortalDraft>>({});
  const [loading, setLoading] = useState(true);
  const [savingDefaults, setSavingDefaults] = useState(false);
  const [savingAppId, setSavingAppId] = useState<string | null>(null);
  const [savingPortalAppId, setSavingPortalAppId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const policyOptions: Array<{
    value: AppDefinition["login_policy"];
    label: string;
    desc: string;
  }> = [
    { value: "open", label: t("apps.policy.openLabel"), desc: t("apps.policy.openDesc") },
    {
      value: "grant_required",
      label: t("apps.policy.grantLabel"),
      desc: t("apps.policy.grantDesc")
    },
    {
      value: "disabled",
      label: t("apps.policy.disabledLabel"),
      desc: t("apps.policy.disabledDesc")
    }
  ];

  const registrationOptions: Array<{
    value: AppDefinition["registration_policy"];
    label: string;
    desc: string;
  }> = [
    {
      value: "open",
      label: t("apps.reg.openLabel"),
      desc: t("apps.reg.openDesc", { brand: branding.name })
    },
    {
      value: "disabled",
      label: t("apps.reg.disabledLabel"),
      desc: t("apps.reg.disabledDesc")
    }
  ];

  const loadApps = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, defaultsRes] = await Promise.all([
        api.adminListApps(),
        api.adminGetAppDefaults()
      ]);
      const list = res.apps ?? [];
      setApps(list);
      setAppDefaults(defaultsRes);
      const drafts: Record<string, PortalDraft> = {};
      for (const a of list) {
        drafts[a.app_id] = buildPortalDraft(a);
      }
      setPortalDrafts(drafts);
    } catch (err) {
      setError(localizeError(err, "apps.errLoad"));
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateAppDefaults = async (payload: {
    default_login_policy?: AppDefinition["login_policy"];
    default_registration_policy?: AppDefinition["registration_policy"];
  }) => {
    if (!appDefaults || !appDefaults.can_edit || savingDefaults) return;
    if (
      payload.default_login_policy &&
      payload.default_login_policy === appDefaults.default_login_policy &&
      !payload.default_registration_policy
    ) {
      return;
    }
    if (
      payload.default_registration_policy &&
      payload.default_registration_policy === appDefaults.default_registration_policy &&
      !payload.default_login_policy
    ) {
      return;
    }
    setSavingDefaults(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await api.adminUpdateAppDefaults(payload);
      setAppDefaults(updated);
      if (payload.default_login_policy) {
        setNotice(t("apps.defaultsUpdatedLogin", { policy: payload.default_login_policy }));
      } else if (payload.default_registration_policy) {
        setNotice(t("apps.defaultsUpdatedReg", { policy: payload.default_registration_policy }));
      }
    } catch (err) {
      setError(localizeError(err, "apps.defaultsErrUpdate"));
    } finally {
      setSavingDefaults(false);
    }
  };

  const updatePortalDraft = (appId: string, patch: Partial<PortalDraft>) => {
    setPortalDrafts((prev) => {
      const base =
        prev[appId] ??
        buildPortalDraft(apps.find((a) => a.app_id === appId) ?? ({ app_id: appId } as AppDefinition));
      return { ...prev, [appId]: { ...base, ...patch } };
    });
  };

  const handleSavePortal = async (appId: string) => {
    const draft = portalDrafts[appId];
    if (!draft) return;
    setSavingPortalAppId(appId);
    setError(null);
    setNotice(null);
    try {
      const parsedOrder = Number.parseInt(draft.public_sort_order.trim() || "0", 10);
      const sortOrder = Number.isFinite(parsedOrder) ? parsedOrder : 0;
      const publicMeta: AppPublicMeta = {
        accent: draft.accent,
        title: { zh: draft.title_zh.trim(), en: draft.title_en.trim() },
        tag: { zh: draft.tag_zh.trim(), en: draft.tag_en.trim() },
        description: { zh: draft.desc_zh.trim(), en: draft.desc_en.trim() }
      };
      const res = await api.adminUpdateAppPortal(appId, {
        public_visible: draft.public_visible,
        public_sort_order: sortOrder,
        public_meta: publicMeta
      });
      setApps((prev) =>
        prev
          .map((a) => (a.app_id === appId ? { ...res.app, health_status: a.health_status } : a))
          .sort(
            (a, b) =>
              (a.public_sort_order ?? 0) - (b.public_sort_order ?? 0) ||
              a.app_id.localeCompare(b.app_id)
          )
      );
      setPortalDrafts((prev) => ({ ...prev, [appId]: buildPortalDraft(res.app) }));
      setNotice(t("apps.portalUpdated", { appId }));
    } catch (err) {
      setError(localizeError(err, "apps.portalErrUpdate"));
    } finally {
      setSavingPortalAppId(null);
    }
  };

  useEffect(() => {
    void loadApps();
  }, []);

  const handlePolicyChange = async (
    appId: string,
    payload: {
      login_policy?: AppDefinition["login_policy"];
      registration_policy?: AppDefinition["registration_policy"];
    }
  ) => {
    setSavingAppId(appId);
    setError(null);
    setNotice(null);
    try {
      const res = await api.adminUpdateAppPolicy(appId, payload);
      setApps((prev) =>
        prev.map((a) =>
          a.app_id === appId ? { ...res.app, health_status: a.health_status } : a
        )
      );
      if (payload.login_policy && payload.registration_policy) {
        setNotice(t("apps.updatedBoth", { appId }));
      } else if (payload.registration_policy) {
        setNotice(t("apps.updatedReg", { appId, policy: payload.registration_policy }));
      } else if (payload.login_policy) {
        setNotice(t("apps.updatedLogin", { appId, policy: payload.login_policy }));
      }
    } catch (err) {
      setError(localizeError(err, "apps.errUpdate"));
    } finally {
      setSavingAppId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("apps.title")}</h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
            {t("apps.subtitle")}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadApps()}
          disabled={loading}
          className="citadel-btn-secondary"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          <span>{t("apps.refresh")}</span>
        </button>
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

      {loading ? (
        <div className="space-y-4">
          {[1, 2].map((i) => (
            <div key={i} className="surface-card h-56 animate-pulse p-5" />
          ))}
        </div>
      ) : (
        <div className="space-y-5">
          {appDefaults && (
            <section className="surface-card p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <SlidersHorizontal
                      className="h-4 w-4 shrink-0"
                      style={{ color: "var(--accent-text)" }}
                    />
                    <h2 className="text-lg font-semibold">{t("apps.defaultsTitle")}</h2>
                    <span
                      className="rounded-full px-2.5 py-0.5 text-xs font-medium"
                      style={{
                        backgroundColor:
                          appDefaults.source === "database"
                            ? "var(--accent-soft)"
                            : "var(--bg-surface-muted)",
                        color:
                          appDefaults.source === "database"
                            ? "var(--accent-text)"
                            : "var(--text-secondary)"
                      }}
                    >
                      {appDefaults.source === "database"
                        ? t("apps.defaultsSourceDb")
                        : t("apps.defaultsSourceConfig")}
                    </span>
                  </div>
                  <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                    {t("apps.defaultsSubtitle")}
                  </p>
                  {!appDefaults.can_edit && (
                    <p className="mt-1.5 text-xs" style={{ color: "var(--warning)" }}>
                      {t("apps.defaultsReadOnlyNote")}
                    </p>
                  )}
                </div>
              </div>

              <div>
                <div className="mb-2 text-xs font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {t("apps.defaultsLoginTitle")}
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  {policyOptions.map((opt) => {
                    const selected = appDefaults.default_login_policy === opt.value;
                    const disabled = savingDefaults || !appDefaults.can_edit;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        disabled={disabled}
                        aria-pressed={selected}
                        onClick={() =>
                          void handleUpdateAppDefaults({ default_login_policy: opt.value })
                        }
                        className="rounded-lg p-3.5 text-left transition-colors"
                        style={{
                          backgroundColor: selected
                            ? "var(--accent-soft)"
                            : "var(--bg-surface-muted)",
                          border: selected
                            ? "1px solid var(--accent)"
                            : "1px solid var(--border-subtle)",
                          opacity: !appDefaults.can_edit && !selected ? 0.7 : 1,
                          cursor: savingDefaults
                            ? "wait"
                            : appDefaults.can_edit
                              ? "pointer"
                              : "not-allowed"
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="text-sm font-medium"
                            style={{
                              color: selected ? "var(--accent-text)" : "var(--text-primary)"
                            }}
                          >
                            {opt.label}
                          </span>
                          {selected && (
                            <Check
                              className="h-4 w-4 shrink-0"
                              style={{ color: "var(--accent-text)" }}
                            />
                          )}
                        </div>
                        <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                          {opt.desc}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div>
                <div className="mb-2 text-xs font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {t("apps.defaultsRegTitle")}
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  {registrationOptions.map((opt) => {
                    const selected = appDefaults.default_registration_policy === opt.value;
                    const disabled = savingDefaults || !appDefaults.can_edit;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        disabled={disabled}
                        aria-pressed={selected}
                        onClick={() =>
                          void handleUpdateAppDefaults({ default_registration_policy: opt.value })
                        }
                        className="rounded-lg p-3.5 text-left transition-colors"
                        style={{
                          backgroundColor: selected
                            ? "var(--accent-soft)"
                            : "var(--bg-surface-muted)",
                          border: selected
                            ? "1px solid var(--accent)"
                            : "1px solid var(--border-subtle)",
                          opacity: !appDefaults.can_edit && !selected ? 0.7 : 1,
                          cursor: savingDefaults
                            ? "wait"
                            : appDefaults.can_edit
                              ? "pointer"
                              : "not-allowed"
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="text-sm font-medium"
                            style={{
                              color: selected ? "var(--accent-text)" : "var(--text-primary)"
                            }}
                          >
                            {opt.label}
                          </span>
                          {selected && (
                            <Check
                              className="h-4 w-4 shrink-0"
                              style={{ color: "var(--accent-text)" }}
                            />
                          )}
                        </div>
                        <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                          {opt.desc}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>
            </section>
          )}

          {apps.map((app) => (
            <section key={app.app_id} className="surface-card p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2.5">
                    <h2 className="text-lg font-semibold">{app.name}</h2>
                    <span
                      className="rounded px-2 py-0.5 font-mono text-xs"
                      style={{
                        backgroundColor: "var(--accent-soft)",
                        color: "var(--accent-text)"
                      }}
                    >
                      {app.app_id}
                    </span>
                    <span
                      className="rounded-full px-2.5 py-0.5 text-xs font-medium"
                      style={{
                        backgroundColor:
                          app.health_status === "healthy"
                            ? "var(--success-soft)"
                            : app.health_status === "unhealthy"
                              ? "var(--danger-soft)"
                              : "var(--warning-soft)",
                        color:
                          app.health_status === "healthy"
                            ? "var(--success)"
                            : app.health_status === "unhealthy"
                              ? "var(--danger)"
                              : "var(--warning)"
                      }}
                    >
                      {app.health_status}
                    </span>
                  </div>
                  <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
                    {app.description}
                  </p>
                </div>

                {app.legacy_token_passthrough && (
                  <span
                    className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium"
                    style={{
                      backgroundColor: "var(--bg-surface-muted)",
                      color: "var(--text-secondary)"
                    }}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("apps.legacyPassthrough")}</span>
                  </span>
                )}
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="surface-muted p-4 space-y-2 text-xs">
                  <div className="font-semibold text-sm">{t("apps.gatewayTitle")}</div>
                  <div className="flex justify-between gap-3">
                    <span style={{ color: "var(--text-secondary)" }}>{t("apps.publicUrl")}</span>
                    <span className="font-mono break-all">{app.public_url || "-"}</span>
                  </div>
                  <div className="flex justify-between gap-3">
                    <span style={{ color: "var(--text-secondary)" }}>{t("apps.adminPath")}</span>
                    <span className="font-mono break-all">{app.admin_path || "-"}</span>
                  </div>
                  <div className="flex justify-between gap-3">
                    <span style={{ color: "var(--text-secondary)" }}>{t("apps.upstreamUrl")}</span>
                    <span className="font-mono break-all">{app.upstream_url || "-"}</span>
                  </div>
                  <div className="flex justify-between gap-3">
                    <span style={{ color: "var(--text-secondary)" }}>OAuth Client ID</span>
                    <span className="font-mono">{app.oauth_client_id || "-"}</span>
                  </div>
                  {app.oauth_redirect_uris && app.oauth_redirect_uris.length > 0 && (
                    <div className="pt-1">
                      <div style={{ color: "var(--text-secondary)" }}>
                        {t("apps.redirectUris")}
                      </div>
                      <ul className="mt-1 space-y-1">
                        {app.oauth_redirect_uris.map((uri) => (
                          <li key={uri} className="font-mono break-all">
                            {uri}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                <div className="surface-muted p-4 space-y-2 text-xs">
                  <div className="font-semibold text-sm">{t("apps.rolesTitle")}</div>
                  <div className="space-y-2.5">
                    {(app.defined_roles ?? []).map((r) => (
                      <div
                        key={r.role}
                        className="rounded-md p-2.5"
                        style={{
                          backgroundColor: "var(--bg-surface)",
                          border: "1px solid var(--border-subtle)"
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium">{r.label}</span>
                          <span className="font-mono" style={{ color: "var(--accent-text)" }}>
                            {r.role}
                          </span>
                        </div>
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {(r.permissions ?? []).map((p) => (
                            <span
                              key={p}
                              className="rounded px-1.5 py-0.5 font-mono text-[11px]"
                              style={{
                                backgroundColor: "var(--bg-surface-muted)",
                                color: "var(--text-secondary)"
                              }}
                            >
                              {p}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* 3-State Login Policy Control */}
              <div>
                <div className="mb-2 text-xs font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {t("apps.loginPolicyTitle")}
                </div>
                <div className="grid gap-3 md:grid-cols-3">
                  {policyOptions.map((opt) => {
                    const selected = app.login_policy === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        disabled={savingAppId === app.app_id}
                        onClick={() => void handlePolicyChange(app.app_id, { login_policy: opt.value })}
                        className="rounded-lg p-3.5 text-left transition-colors"
                        style={{
                          backgroundColor: selected ? "var(--accent-soft)" : "var(--bg-surface-muted)",
                          border: selected
                            ? "1px solid var(--accent)"
                            : "1px solid var(--border-subtle)",
                          cursor: savingAppId === app.app_id ? "wait" : "pointer"
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="text-sm font-medium"
                            style={{ color: selected ? "var(--accent-text)" : "var(--text-primary)" }}
                          >
                            {opt.label}
                          </span>
                          {selected && (
                            <Check className="h-4 w-4 shrink-0" style={{ color: "var(--accent-text)" }} />
                          )}
                        </div>
                        <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                          {opt.desc}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* 2-State Registration Policy Control */}
              <div>
                <div className="mb-2 text-xs font-semibold" style={{ color: "var(--text-secondary)" }}>
                  {t("apps.regPolicyTitle")}
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  {registrationOptions.map((opt) => {
                    const selected = app.registration_policy === opt.value;
                    return (
                      <button
                        key={opt.value}
                        type="button"
                        disabled={savingAppId === app.app_id}
                        onClick={() =>
                          void handlePolicyChange(app.app_id, { registration_policy: opt.value })
                        }
                        className="rounded-lg p-3.5 text-left transition-colors"
                        style={{
                          backgroundColor: selected ? "var(--accent-soft)" : "var(--bg-surface-muted)",
                          border: selected
                            ? "1px solid var(--accent)"
                            : "1px solid var(--border-subtle)",
                          cursor: savingAppId === app.app_id ? "wait" : "pointer"
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="text-sm font-medium"
                            style={{ color: selected ? "var(--accent-text)" : "var(--text-primary)" }}
                          >
                            {opt.label}
                          </span>
                          {selected && (
                            <Check className="h-4 w-4 shrink-0" style={{ color: "var(--accent-text)" }} />
                          )}
                        </div>
                        <p className="mt-1 text-xs" style={{ color: "var(--text-secondary)" }}>
                          {opt.desc}
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Public Portal Metadata Editor */}
              {(() => {
                const draft = portalDrafts[app.app_id] ?? buildPortalDraft(app);
                const savingPortal = savingPortalAppId === app.app_id;
                return (
                  <details
                    className="group rounded-lg"
                    style={{
                      backgroundColor: "var(--bg-surface-muted)",
                      border: "1px solid var(--border-subtle)"
                    }}
                  >
                    <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-sm font-medium select-none">
                      <span className="flex items-center gap-2">
                        <Globe className="h-4 w-4" style={{ color: "var(--accent-text)" }} />
                        <span>{t("apps.portalTitle")}</span>
                        {app.public_visible === false && (
                          <span
                            className="rounded px-1.5 py-0.5 text-[11px] font-medium"
                            style={{
                              backgroundColor: "var(--warning-soft)",
                              color: "var(--warning)"
                            }}
                          >
                            {t("apps.portalHiddenBadge")}
                          </span>
                        )}
                      </span>
                      <ChevronDown
                        className="h-4 w-4 transition-transform group-open:rotate-180"
                        style={{ color: "var(--text-secondary)" }}
                      />
                    </summary>

                    <div
                      className="space-y-4 px-4 pb-4 pt-3 text-xs"
                      style={{ borderTop: "1px solid var(--border-subtle)" }}
                    >
                      <p style={{ color: "var(--text-secondary)" }}>{t("apps.portalSubtitle")}</p>

                      <div className="grid gap-3 md:grid-cols-3">
                        <label className="flex items-center gap-2.5 self-end pb-2 text-sm font-medium cursor-pointer">
                          <input
                            type="checkbox"
                            checked={draft.public_visible}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { public_visible: e.target.checked })
                            }
                            className="h-4 w-4 accent-[var(--accent)]"
                          />
                          <span>{t("apps.portalVisible")}</span>
                        </label>

                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalSortOrder")}
                          </span>
                          <input
                            type="number"
                            min={-9999}
                            max={9999}
                            value={draft.public_sort_order}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { public_sort_order: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>

                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalAccent")}
                          </span>
                          <select
                            value={draft.accent}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, {
                                accent: e.target.value as PortalDraft["accent"]
                              })
                            }
                            className="citadel-input w-full text-sm"
                          >
                            <option value="">{t("apps.portalAccentAuto")}</option>
                            <option value="blue">{t("apps.portalAccentBlue")}</option>
                            <option value="violet">{t("apps.portalAccentViolet")}</option>
                            <option value="teal">{t("apps.portalAccentTeal")}</option>
                            <option value="slate">{t("apps.portalAccentSlate")}</option>
                          </select>
                        </label>
                      </div>

                      <div className="grid gap-3 md:grid-cols-2">
                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalTitleZh")}
                          </span>
                          <input
                            type="text"
                            maxLength={80}
                            placeholder={app.name}
                            value={draft.title_zh}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { title_zh: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalTitleEn")}
                          </span>
                          <input
                            type="text"
                            maxLength={80}
                            placeholder={app.name}
                            value={draft.title_en}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { title_en: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalTagZh")}
                          </span>
                          <input
                            type="text"
                            maxLength={40}
                            value={draft.tag_zh}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { tag_zh: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalTagEn")}
                          </span>
                          <input
                            type="text"
                            maxLength={40}
                            value={draft.tag_en}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { tag_en: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalDescZh")}
                          </span>
                          <textarea
                            rows={2}
                            maxLength={240}
                            value={draft.desc_zh}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { desc_zh: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="block font-medium" style={{ color: "var(--text-secondary)" }}>
                            {t("apps.portalDescEn")}
                          </span>
                          <textarea
                            rows={2}
                            maxLength={240}
                            value={draft.desc_en}
                            onChange={(e) =>
                              updatePortalDraft(app.app_id, { desc_en: e.target.value })
                            }
                            className="citadel-input w-full text-sm"
                          />
                        </label>
                      </div>

                      <div className="flex justify-end">
                        <button
                          type="button"
                          disabled={savingPortal}
                          onClick={() => void handleSavePortal(app.app_id)}
                          className="citadel-btn-primary text-xs"
                        >
                          <Save className="h-3.5 w-3.5" />
                          <span>{savingPortal ? t("apps.portalSaving") : t("apps.portalSave")}</span>
                        </button>
                      </div>
                    </div>
                  </details>
                );
              })()}
            </section>
          ))}
        </div>
      )}
    </div>
  );
}

import { useEffect, useId, useState, type FormEvent } from "react";
import { ChevronLeft, ChevronRight, RefreshCw, Search } from "lucide-react";
import { api, type AuditLogItem } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { ModalDialog } from "../components/ModalDialog";

const PAGE_SIZE = 25;

export function AuditPage() {
  const { t, localizeError, formatDateTime } = useI18n();
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);

  const [actionFilter, setActionFilter] = useState("");
  const [appFilter, setAppFilter] = useState("");
  const [queryFilter, setQueryFilter] = useState("");
  const [appliedFilters, setAppliedFilters] = useState({
    action: "",
    app_id: "",
    q: ""
  });

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedLog, setSelectedLog] = useState<AuditLogItem | null>(null);

  const headingId = useId();

  const loadLogs = async (nextOffset: number, filters: typeof appliedFilters) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.adminAuditLogs({
        action: filters.action || undefined,
        app_id: filters.app_id || undefined,
        q: filters.q || undefined,
        limit: PAGE_SIZE,
        offset: nextOffset
      });
      setItems(res.items ?? []);
      setTotal(res.total ?? 0);
      setOffset(res.offset ?? nextOffset);
    } catch (err) {
      setError(localizeError(err, "audit.errLoad"));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadLogs(0, appliedFilters);
  }, [appliedFilters]);

  const handleSearch = (e: FormEvent) => {
    e.preventDefault();
    setAppliedFilters({
      action: actionFilter.trim(),
      app_id: appFilter.trim(),
      q: queryFilter.trim()
    });
  };

  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const currentPage = Math.floor(offset / PAGE_SIZE) + 1;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 id={headingId} className="text-2xl font-semibold tracking-tight">
            {t("audit.title")}
          </h1>
          <p className="mt-1 text-sm" style={{ color: "var(--text-secondary)" }}>
            {t("audit.subtitle")}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadLogs(offset, appliedFilters)}
          disabled={loading}
          className="citadel-btn-secondary"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          <span>{t("common.refresh")}</span>
        </button>
      </div>

      <form onSubmit={handleSearch} className="surface-card grid gap-3 p-4 sm:grid-cols-4">
        <div>
          <label htmlFor="audit-action" className="mb-1 block text-xs font-medium">
            {t("audit.filterAction")}
          </label>
          <input
            id="audit-action"
            type="text"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder={t("audit.filterActionPlaceholder")}
            className="citadel-input font-mono text-xs"
          />
        </div>
        <div>
          <label htmlFor="audit-app" className="mb-1 block text-xs font-medium">
            {t("audit.filterApp")}
          </label>
          <input
            id="audit-app"
            type="text"
            value={appFilter}
            onChange={(e) => setAppFilter(e.target.value)}
            placeholder={t("audit.filterAppPlaceholder")}
            className="citadel-input font-mono text-xs"
          />
        </div>
        <div>
          <label htmlFor="audit-q" className="mb-1 block text-xs font-medium">
            {t("audit.filterQuery")}
          </label>
          <input
            id="audit-q"
            type="text"
            value={queryFilter}
            onChange={(e) => setQueryFilter(e.target.value)}
            placeholder={t("audit.filterQueryPlaceholder")}
            className="citadel-input text-xs"
          />
        </div>
        <div className="flex items-end">
          <button type="submit" className="citadel-btn-primary w-full text-xs">
            <Search className="h-3.5 w-3.5" />
            <span>{t("audit.filterSubmit")}</span>
          </button>
        </div>
      </form>

      {error && (
        <div
          className="surface-card p-4 text-sm"
          style={{ backgroundColor: "var(--danger-soft)", color: "var(--danger)" }}
        >
          {error}
        </div>
      )}

      <div
        tabIndex={0}
        role="region"
        aria-labelledby={headingId}
        className="table-wrapper"
        style={{
          ["--label-2" as string]: `"${t("audit.colActor")}"`,
          ["--label-3" as string]: `"${t("audit.colApp")}"`,
          ["--label-4" as string]: `"${t("audit.colTarget")}"`,
          ["--label-5" as string]: `"${t("audit.colTime")}"`,
          ["--label-6" as string]: `"${t("audit.labelDetails")}"`
        }}
      >
        <table className="citadel-table">
          <thead>
            <tr>
              <th scope="col">{t("audit.colAction")}</th>
              <th scope="col">{t("audit.colActor")}</th>
              <th scope="col">{t("audit.colApp")}</th>
              <th scope="col">{t("audit.colTarget")}</th>
              <th scope="col">{t("audit.colTime")}</th>
              <th scope="col">{t("audit.colMeta")}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={6} className="py-8 text-center" style={{ color: "var(--text-secondary)" }}>
                  {t("audit.loading")}
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center" style={{ color: "var(--text-secondary)" }}>
                  {t("audit.empty")}
                </td>
              </tr>
            ) : (
              items.map((item) => (
                <tr key={item.id}>
                  <th scope="row" className="font-mono text-xs">
                    {item.action}
                  </th>
                  <td className="text-xs">{item.actor_email || item.actor_id || "-"}</td>
                  <td className="font-mono text-xs">{item.target_app_id || "-"}</td>
                  <td className="font-mono text-xs">{item.target_user_id || "-"}</td>
                  <td className="text-xs whitespace-nowrap">{formatDateTime(item.created_at)}</td>
                  <td>
                    <button
                      type="button"
                      onClick={() => setSelectedLog(item)}
                      className="citadel-btn-secondary px-2.5 py-1 text-xs"
                    >
                      {t("audit.viewJson")}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="flex items-center justify-between text-xs">
        <span style={{ color: "var(--text-secondary)" }}>
          {t("audit.pagination", { total, page: currentPage, pages: pageCount })}
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={offset === 0 || loading}
            onClick={() => void loadLogs(Math.max(0, offset - PAGE_SIZE), appliedFilters)}
            className="citadel-btn-secondary px-2.5 py-1 text-xs"
          >
            <ChevronLeft className="h-3.5 w-3.5" />
            <span>{t("audit.prev")}</span>
          </button>
          <button
            type="button"
            disabled={offset + PAGE_SIZE >= total || loading}
            onClick={() => void loadLogs(offset + PAGE_SIZE, appliedFilters)}
            className="citadel-btn-secondary px-2.5 py-1 text-xs"
          >
            <span>{t("audit.next")}</span>
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <ModalDialog
        open={Boolean(selectedLog)}
        onClose={() => setSelectedLog(null)}
        title={t("audit.dialogTitle", {
          id: selectedLog?.id ?? "",
          action: selectedLog?.action ?? ""
        })}
        subtitle={selectedLog ? formatDateTime(selectedLog.created_at) : undefined}
      >
        {selectedLog && (
          <pre className="surface-muted overflow-x-auto p-4 font-mono text-xs leading-relaxed">
            {JSON.stringify(selectedLog, null, 2)}
          </pre>
        )}
      </ModalDialog>
    </div>
  );
}

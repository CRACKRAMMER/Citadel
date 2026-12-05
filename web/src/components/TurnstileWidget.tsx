import { useEffect, useRef, useState } from "react";
import { useTheme } from "../lib/theme";
import { useI18n } from "../lib/i18n";

interface TurnstileAPI {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string;
      action?: string;
      theme?: "light" | "dark" | "auto";
      size?: "normal" | "flexible" | "compact";
      language?: string;
      callback?: (token: string) => void;
      "expired-callback"?: () => void;
      "error-callback"?: () => void;
    }
  ) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileAPI;
    __citadelTurnstileLoader?: Promise<TurnstileAPI>;
  }
}

function loadTurnstileScript(errMsg: string): Promise<TurnstileAPI> {
  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }
  if (window.__citadelTurnstileLoader) {
    return window.__citadelTurnstileLoader;
  }

  window.__citadelTurnstileLoader = new Promise<TurnstileAPI>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(
      'script[src*="challenges.cloudflare.com/turnstile/v0/api.js"]'
    );
    const failAndReset = (node?: HTMLScriptElement | null) => {
      window.__citadelTurnstileLoader = undefined;
      if (node && node.parentNode) {
        node.parentNode.removeChild(node);
      }
      reject(new Error(errMsg));
    };
    const finish = (node?: HTMLScriptElement | null) => {
      if (window.turnstile) {
        resolve(window.turnstile);
      } else {
        failAndReset(node);
      }
    };
    if (existing) {
      existing.addEventListener("load", () => finish(existing), { once: true });
      existing.addEventListener("error", () => failAndReset(existing), {
        once: true
      });
      return;
    }

    const script = document.createElement("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
    script.async = true;
    script.defer = true;
    script.onload = () => finish(script);
    script.onerror = () => failAndReset(script);
    document.head.appendChild(script);
  });

  return window.__citadelTurnstileLoader;
}

interface TurnstileWidgetProps {
  siteKey: string;
  action: string;
  resetKey?: number;
  onTokenChange: (token: string) => void;
}

export function TurnstileWidget({
  siteKey,
  action,
  resetKey = 0,
  onTokenChange
}: TurnstileWidgetProps) {
  const { resolved: resolvedTheme } = useTheme();
  const { lang, t } = useI18n();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenRef = useRef(onTokenChange);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    onTokenRef.current = onTokenChange;
  }, [onTokenChange]);

  useEffect(() => {
    if (!siteKey) return;
    let cancelled = false;
    setLoadError(null);
    onTokenRef.current("");

    const mount = async () => {
      try {
        const api = await loadTurnstileScript(t("turnstile.loadScriptError"));
        if (cancelled || !containerRef.current) return;

        widgetIdRef.current = api.render(containerRef.current, {
          sitekey: siteKey,
          action,
          theme: resolvedTheme,
          size: "flexible",
          language: lang === "en" ? "en" : "zh-cn",
          callback: (token) => {
            onTokenRef.current(token);
          },
          "expired-callback": () => {
            onTokenRef.current("");
          },
          "error-callback": () => {
            onTokenRef.current("");
          }
        });
      } catch (err) {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : t("turnstile.loadError"));
        }
      }
    };

    void mount();

    return () => {
      cancelled = true;
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore cleanup failure
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey, action, resolvedTheme, lang, t]);

  useEffect(() => {
    if (resetKey === 0) return;
    onTokenRef.current("");
    if (widgetIdRef.current && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // ignore reset failure
      }
    }
  }, [resetKey]);

  if (!siteKey) return null;

  return (
    <div className="space-y-1.5">
      <div ref={containerRef} className="min-h-[65px] w-full overflow-x-auto" />
      {loadError && (
        <p className="text-xs" style={{ color: "var(--danger)" }}>
          {loadError}
        </p>
      )}
    </div>
  );
}

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

export type ThemeChoice = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const STORAGE_KEY = "color-scheme";

function readSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || !window.matchMedia) {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function readStoredChoice(): ThemeChoice {
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    if (val === "light" || val === "dark") {
      return val;
    }
  } catch {
    // Ignore storage read failures.
  }
  return "system";
}

function applyThemeMetas(choice: ThemeChoice, resolved: ResolvedTheme): void {
  if (typeof document === "undefined") return;
  const cs = document.querySelector('meta[name="color-scheme"]');
  if (cs) {
    cs.setAttribute("content", choice === "system" ? "light dark" : choice);
  }
  const tc = document.querySelector('meta[name="theme-color"]');
  if (tc) {
    tc.setAttribute("content", resolved === "dark" ? "#0b0f17" : "#f4f6f9");
  }
}

interface ThemeContextValue {
  choice: ThemeChoice;
  resolved: ResolvedTheme;
  systemResolved: ResolvedTheme;
  setChoice: (next: ThemeChoice) => void;
}

const ThemeContext = createContext<ThemeContextValue>({
  choice: "system",
  resolved: "light",
  systemResolved: "light",
  setChoice: () => {}
});

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [choice, setChoiceState] = useState<ThemeChoice>(() => readStoredChoice());
  const [systemResolved, setSystemResolved] = useState<ResolvedTheme>(() => readSystemTheme());

  const resolved: ResolvedTheme = choice === "system" ? systemResolved : choice;

  useEffect(() => {
    applyThemeMetas(choice, resolved);
  }, [choice, resolved]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (event: MediaQueryListEvent) => {
      setSystemResolved(event.matches ? "dark" : "light");
    };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === STORAGE_KEY || event.key === null) {
        setChoiceState(readStoredChoice());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setChoice = useCallback((next: ThemeChoice) => {
    try {
      if (next === "system") {
        localStorage.removeItem(STORAGE_KEY);
      } else {
        localStorage.setItem(STORAGE_KEY, next);
      }
    } catch {
      // Apply theme in-memory even if storage is unavailable.
    }
    setChoiceState(next);
  }, []);

  return (
    <ThemeContext.Provider value={{ choice, resolved, systemResolved, setChoice }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeContextValue {
  return useContext(ThemeContext);
}

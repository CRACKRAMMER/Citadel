import { type ReactNode } from "react";
import { useBackground } from "../lib/background";
import { BackdropLayer } from "./BackdropLayer";
import { BrandMark } from "./BrandMark";
import { PreferencesBar } from "./PreferencesBar";

interface AuthShellProps {
  title: string;
  subtitle?: string;
  children: ReactNode;
}

export function AuthShell({ title, subtitle, children }: AuthShellProps) {
  const { preset } = useBackground();
  const hasBackdrop = preset !== "minimal";

  return (
    <div
      className={`relative flex min-h-dvh flex-col overflow-x-clip ${hasBackdrop ? "auth-has-backdrop" : ""}`}
      style={{ backgroundColor: "var(--bg-canvas)" }}
    >
      <BackdropLayer intensity="full" />

      <header className="relative z-10 flex w-full items-center justify-end px-4 pt-4 sm:px-6 sm:pt-5">
        <PreferencesBar placement="topbar" />
      </header>

      <main className="relative z-10 mx-auto flex w-full max-w-md flex-1 flex-col justify-center px-4 pb-10 pt-4 sm:pt-6">
        <div className="space-y-6">
          <div className="text-center">
            <div className="mb-4 flex justify-center">
              <BrandMark size="lg" variant="solid" />
            </div>
            <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
            {subtitle && (
              <p
                className="mt-1.5 text-sm text-balance"
                style={{ color: "var(--text-secondary)" }}
              >
                {subtitle}
              </p>
            )}
          </div>

          {children}
        </div>
      </main>
    </div>
  );
}

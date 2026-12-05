import { useEffect, useState } from "react";
import { useBranding } from "../lib/branding";

interface BrandMarkProps {
  size?: "sm" | "md" | "lg";
  variant?: "soft" | "solid";
  className?: string;
}

const BOX_DIMENSIONS: Record<"sm" | "md" | "lg", string> = {
  sm: "h-7 min-w-7 rounded-lg",
  md: "h-10 min-w-10 rounded-xl",
  lg: "h-12 min-w-12 rounded-2xl"
};

const ICON_DIMENSIONS: Record<"sm" | "md" | "lg", string> = {
  sm: "h-4 w-4",
  md: "h-5 w-5",
  lg: "h-7 w-7"
};

const MARK_TYPOGRAPHY: Record<"sm" | "md" | "lg", string> = {
  sm: "px-2 text-[11px] tracking-[0.12em]",
  md: "px-2.5 text-xs tracking-[0.14em]",
  lg: "px-3.5 text-sm tracking-[0.16em]"
};

export function OrbitalRingIcon({ className = "h-6 w-6" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M46.86 18.62 A20 20 0 1 0 46.86 45.38"
        stroke="currentColor"
        strokeWidth="7"
        strokeLinecap="round"
      />
      <circle cx="32" cy="32" r="7.5" fill="currentColor" />
      <circle cx="51" cy="32" r="4" fill="currentColor" />
    </svg>
  );
}

export function BrandMark({ size = "md", variant = "soft", className = "" }: BrandMarkProps) {
  const branding = useBranding();
  const [imgFailed, setImgFailed] = useState(false);

  useEffect(() => {
    setImgFailed(false);
  }, [branding.logo_url]);

  const baseStyle =
    variant === "solid"
      ? {
          backgroundColor: "var(--accent)",
          color: "#ffffff",
          boxShadow: "0 6px 18px -4px color-mix(in srgb, var(--accent) 45%, transparent)"
        }
      : {
          backgroundColor: "var(--accent-soft)",
          color: "var(--accent-text)",
          border: "1px solid color-mix(in srgb, var(--accent) 22%, transparent)"
        };

  if (branding.logo_url && !imgFailed) {
    return (
      <div
        aria-hidden="true"
        className={`inline-flex shrink-0 items-center justify-center overflow-hidden p-1.5 ${BOX_DIMENSIONS[size]} ${className}`.trim()}
        style={baseStyle}
      >
        <img
          src={branding.logo_url}
          alt=""
          decoding="async"
          referrerPolicy="no-referrer"
          onError={() => setImgFailed(true)}
          className="h-full w-full object-contain"
        />
      </div>
    );
  }

  if (branding.mark) {
    return (
      <div
        aria-hidden="true"
        className={`inline-flex shrink-0 items-center justify-center font-mono font-bold leading-none select-none ${BOX_DIMENSIONS[size]} ${MARK_TYPOGRAPHY[size]} ${className}`.trim()}
        style={baseStyle}
      >
        {branding.mark}
      </div>
    );
  }

  return (
    <div
      aria-hidden="true"
      className={`inline-flex shrink-0 items-center justify-center ${BOX_DIMENSIONS[size]} ${className}`.trim()}
      style={baseStyle}
    >
      <OrbitalRingIcon className={ICON_DIMENSIONS[size]} />
    </div>
  );
}

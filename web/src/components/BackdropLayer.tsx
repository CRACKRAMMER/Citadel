import { useBackground } from "../lib/background";
import { toSafeCssUrl } from "../lib/branding";

interface BackdropLayerProps {
  intensity?: "full" | "subtle";
}

/**
 * Pure CSS / inline SVG decorative backdrop layer rendered behind page content.
 * Automatically hidden in Forced Colors Mode so system contrast is preserved.
 */
export function BackdropLayer({ intensity = "full" }: BackdropLayerProps) {
  const { preset, customImageUrl } = useBackground();

  if (preset === "minimal") {
    return null;
  }

  return (
    <div
      aria-hidden="true"
      className="citadel-backdrop"
      data-bg={preset}
      data-intensity={intensity}
    >
      {preset === "orbital" && (
        <svg
          className="citadel-backdrop-orbital-svg"
          viewBox="0 0 1440 900"
          fill="none"
          preserveAspectRatio="xMidYMid slice"
          xmlns="http://www.w3.org/2000/svg"
        >
          <g transform="translate(720 430)">
            <circle r="210" stroke="currentColor" strokeWidth="1" strokeOpacity="0.16" />
            <circle
              r="340"
              stroke="currentColor"
              strokeWidth="1"
              strokeDasharray="4 8"
              strokeOpacity="0.14"
            />
            <circle r="490" stroke="currentColor" strokeWidth="1" strokeOpacity="0.1" />
            <circle r="660" stroke="currentColor" strokeWidth="1" strokeOpacity="0.06" />

            <g transform="rotate(-24)">
              <ellipse
                rx="540"
                ry="190"
                stroke="currentColor"
                strokeWidth="1.25"
                strokeOpacity="0.18"
              />
              <ellipse
                rx="380"
                ry="135"
                stroke="currentColor"
                strokeWidth="1"
                strokeOpacity="0.13"
              />
              <circle cx="540" cy="0" r="4.5" fill="var(--accent)" fillOpacity="0.45" />
              <circle cx="-380" cy="0" r="3" fill="var(--accent)" fillOpacity="0.35" />
            </g>

            <g transform="rotate(32)">
              <ellipse
                rx="600"
                ry="170"
                stroke="currentColor"
                strokeWidth="1"
                strokeOpacity="0.1"
              />
              <circle cx="0" cy="-170" r="3.5" fill="var(--accent)" fillOpacity="0.32" />
            </g>
          </g>
        </svg>
      )}

      {preset === "custom" && toSafeCssUrl(customImageUrl) && (
        <>
          <div
            className="citadel-backdrop-image"
            style={{ backgroundImage: toSafeCssUrl(customImageUrl) }}
          />
          <div className="citadel-backdrop-scrim" />
        </>
      )}
    </div>
  );
}

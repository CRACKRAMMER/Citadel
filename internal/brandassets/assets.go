package brandassets

// OrbitalRingIconSVG is the canonical colored brand emblem (64x64 viewBox) hosted at /brand/icon.svg
// for unified cross-site use across Citadel, sibling web apps, and OAuth directories.
const OrbitalRingIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="16" fill="#2563EB"/>
  <path d="M44.38 20.85 A16.67 16.67 0 1 0 44.38 43.15" stroke="#FFFFFF" stroke-width="5.8" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="6.25" fill="#FFFFFF"/>
  <circle cx="47.8" cy="32" r="3.35" fill="#FFFFFF"/>
</svg>
`

// OrbitalRingFaviconSVG is the adaptive browser favicon hosted at /favicon.svg.
// It adapts its stroke/fill contrast automatically between light and dark browser tab chrome.
const OrbitalRingFaviconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <style>
    .mark { color: #2563EB; }
    @media (prefers-color-scheme: dark) {
      .mark { color: #60A5FA; }
    }
  </style>
  <g class="mark">
    <path d="M46.86 18.62 A20 20 0 1 0 46.86 45.38" stroke="currentColor" stroke-width="7.2" stroke-linecap="round"/>
    <circle cx="32" cy="32" r="7.5" fill="currentColor"/>
    <circle cx="51" cy="32" r="4" fill="currentColor"/>
  </g>
</svg>
`

// OrbitalRingMonoSVG is a pure currentColor vector mark hosted at /brand/icon-mono.svg
// for downstream apps that tint the symbol via CSS color.
const OrbitalRingMonoSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <path d="M46.86 18.62 A20 20 0 1 0 46.86 45.38" stroke="currentColor" stroke-width="7" stroke-linecap="round"/>
  <circle cx="32" cy="32" r="7.5" fill="currentColor"/>
  <circle cx="51" cy="32" r="4" fill="currentColor"/>
</svg>
`

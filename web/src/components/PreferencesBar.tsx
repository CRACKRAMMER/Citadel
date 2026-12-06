import { Fragment, useCallback, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { ChevronDown, Globe, Monitor, Moon, Sun } from "lucide-react";
import { useBackground } from "../lib/background";
import { toSafeCssUrl, type BackgroundPreset } from "../lib/branding";
import { useTheme, type ThemeChoice } from "../lib/theme";
import { useI18n, type LangChoice } from "../lib/i18n";

interface DropdownOption {
  value: string;
  label: string;
  hint?: string;
  icon?: ReactNode;
}

interface DropdownSection {
  key: string;
  heading?: string;
  groupLabel: string;
  options: DropdownOption[];
  value: string;
  onSelect: (next: string) => void;
}

interface PopoverMenuProps {
  triggerIcon: ReactNode;
  triggerLabel: string;
  triggerAriaLabel: string;
  sections: DropdownSection[];
  align?: "start" | "end";
  placement?: "bottom" | "top";
  fullWidth?: boolean;
  iconOnly?: boolean;
}

function supportsCommandInvokers(): boolean {
  return (
    typeof HTMLButtonElement !== "undefined" &&
    "commandForElement" in HTMLButtonElement.prototype
  );
}

function supportsFocusGroup(): boolean {
  return typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype;
}

function supportsAnchorArea(): boolean {
  return (
    typeof CSS !== "undefined" &&
    typeof CSS.supports === "function" &&
    CSS.supports("position-area", "block-end")
  );
}

function DropdownMenu({
  triggerIcon,
  triggerLabel,
  triggerAriaLabel,
  sections,
  align = "end",
  placement = "bottom",
  fullWidth = false,
  iconOnly = false
}: PopoverMenuProps) {
  const triggerId = useId();
  const popoverId = useId();
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const enterOnOpenRef = useRef(false);
  const pointerDownRef = useRef(false);
  const [open, setOpen] = useState(false);

  const focusFirstItem = useCallback(() => {
    const first = menuRef.current?.querySelector<HTMLButtonElement>("button:not(:disabled)");
    first?.focus({ preventScroll: true });
  }, []);

  const positionFallback = useCallback(() => {
    if (supportsAnchorArea()) return;
    const trigger = triggerRef.current;
    const pop = popoverRef.current;
    if (!trigger || !pop) return;
    const rect = trigger.getBoundingClientRect();
    const popRect = pop.getBoundingClientRect();
    const gap = 6;
    const pad = 8;

    let top =
      placement === "top" ? rect.top - popRect.height - gap : rect.bottom + gap;
    if (placement === "bottom" && top + popRect.height > window.innerHeight - pad) {
      top = Math.max(pad, rect.top - popRect.height - gap);
    } else if (placement === "top" && top < pad) {
      top = Math.min(window.innerHeight - popRect.height - pad, rect.bottom + gap);
    }

    let left = align === "start" ? rect.left : rect.right - popRect.width;
    if (left < pad) left = pad;
    if (left + popRect.width > window.innerWidth - pad) {
      left = Math.max(pad, window.innerWidth - popRect.width - pad);
    }

    pop.style.top = `${Math.round(top)}px`;
    pop.style.left = `${Math.round(left)}px`;
  }, [align, placement]);

  const closeAndRestore = useCallback((fromPointer: boolean) => {
    const pop = popoverRef.current;
    const trigger = triggerRef.current;
    if (trigger) {
      try {
        (trigger as HTMLButtonElement & { focus: (o?: FocusOptions & { focusVisible?: boolean }) => void }).focus({
          preventScroll: true,
          focusVisible: !fromPointer
        });
      } catch {
        trigger.focus({ preventScroll: true });
      }
    }
    if (pop && pop.matches(":popover-open")) {
      pop.hidePopover();
    }
  }, []);

  // Fallback role inference & arrow-key navigation when native focusgroup is unavailable.
  useEffect(() => {
    const group = menuRef.current;
    if (!group || supportsFocusGroup()) return;
    group.setAttribute("role", "menu");
    const onKeyDown = (event: KeyboardEvent) => {
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
      const items = Array.from(group.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"));
      if (items.length === 0) return;
      const current = items.indexOf(document.activeElement as HTMLButtonElement);
      const next =
        event.key === "Home"
          ? 0
          : event.key === "End"
            ? items.length - 1
            : current < 0
              ? 0
              : (current + (event.key === "ArrowUp" ? -1 : 1) + items.length) % items.length;
      event.preventDefault();
      event.stopImmediatePropagation();
      items[next].focus({ preventScroll: true });
    };
    group.addEventListener("keydown", onKeyDown, true);
    return () => group.removeEventListener("keydown", onKeyDown, true);
  }, []);

  // Keep aria-expanded synced strictly in the popover's toggle event + handle fallback positioning.
  useEffect(() => {
    const pop = popoverRef.current;
    if (!pop) return;

    const onToggle = (event: Event) => {
      const toggleEvent = event as ToggleEvent;
      const isNowOpen = toggleEvent.newState === "open";
      setOpen(isNowOpen);
      if (isNowOpen) {
        positionFallback();
        if (enterOnOpenRef.current) {
          enterOnOpenRef.current = false;
          focusFirstItem();
        } else if (pointerDownRef.current) {
          pointerDownRef.current = false;
          try {
            (
              triggerRef.current as
                | (HTMLButtonElement & { focus: (o?: FocusOptions & { focusVisible?: boolean }) => void })
                | null
            )?.focus({ preventScroll: true, focusVisible: false });
          } catch {
            // ignore
          }
        }
      } else {
        enterOnOpenRef.current = false;
        pointerDownRef.current = false;
      }
    };

    const onFocusIn = (event: FocusEvent) => {
      if (!pop.matches(":popover-open")) return;
      const target = event.target as Node | null;
      if (target && !pop.contains(target) && target !== triggerRef.current) {
        pop.hidePopover();
      }
    };

    pop.addEventListener("toggle", onToggle);
    document.addEventListener("focusin", onFocusIn);
    window.addEventListener("resize", positionFallback);
    return () => {
      pop.removeEventListener("toggle", onToggle);
      document.removeEventListener("focusin", onFocusIn);
      window.removeEventListener("resize", positionFallback);
    };
  }, [focusFirstItem, positionFallback]);

  const handleTriggerPointerDown = (e: React.PointerEvent<HTMLButtonElement>) => {
    e.preventDefault();
    pointerDownRef.current = true;
  };

  const handleTriggerClick = (e: React.MouseEvent<HTMLButtonElement>) => {
    const fromKeyboard = e.detail === 0;
    if (fromKeyboard) {
      pointerDownRef.current = false;
      enterOnOpenRef.current = true;
    }
    if (supportsCommandInvokers()) {
      return;
    }
    e.preventDefault();
    const pop = popoverRef.current;
    if (!pop) return;
    if (pop.matches(":popover-open")) {
      closeAndRestore(!fromKeyboard);
    } else {
      try {
        (pop as HTMLElement & { showPopover: (opts?: { source?: HTMLElement }) => void }).showPopover({
          source: triggerRef.current ?? undefined
        });
      } catch {
        pop.showPopover();
      }
    }
  };

  const handleTriggerKeyDown = (e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const pop = popoverRef.current;
      if (!pop) return;
      if (pop.matches(":popover-open")) {
        focusFirstItem();
      } else {
        enterOnOpenRef.current = true;
        triggerRef.current?.click();
      }
    }
  };

  const handleMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closeAndRestore(false);
    } else if (e.key === "Tab") {
      const pop = popoverRef.current;
      if (pop && pop.matches(":popover-open")) {
        pop.hidePopover();
      }
    }
  };

  const invokerProps = {
    commandfor: popoverId,
    command: "toggle-popover"
  } as Record<string, string>;

  const focusgroupProps = {
    focusgroup: "menu nomemory"
  } as Record<string, string>;

  return (
    <div className={fullWidth && !iconOnly ? "min-w-0 flex-1" : "inline-flex"}>
      <button
        ref={triggerRef}
        id={triggerId}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={triggerAriaLabel}
        title={iconOnly ? triggerAriaLabel : undefined}
        onPointerDown={handleTriggerPointerDown}
        onClick={handleTriggerClick}
        onKeyDown={handleTriggerKeyDown}
        className={`citadel-menu-trigger ${
          iconOnly ? "citadel-menu-trigger-icon" : fullWidth ? "w-full" : ""
        }`}
        {...invokerProps}
      >
        {iconOnly ? (
          <span aria-hidden="true" className="inline-flex shrink-0" style={{ color: "var(--text-secondary)" }}>
            {triggerIcon}
          </span>
        ) : (
          <>
            <span className="inline-flex items-center gap-1.5 min-w-0">
              <span aria-hidden="true" className="inline-flex shrink-0" style={{ color: "var(--text-secondary)" }}>
                {triggerIcon}
              </span>
              <span className="truncate">{triggerLabel}</span>
            </span>
            <ChevronDown
              aria-hidden="true"
              className={`h-3.5 w-3.5 shrink-0 transition-transform duration-150 ${open ? "rotate-180" : ""}`}
              style={{ color: "var(--text-secondary)" }}
            />
          </>
        )}
      </button>

      <div
        ref={popoverRef}
        id={popoverId}
        popover="auto"
        data-align={align}
        data-placement={placement}
        className="citadel-menu-popover"
      >
        <div
          ref={menuRef}
          aria-labelledby={triggerId}
          onKeyDown={handleMenuKeyDown}
          {...focusgroupProps}
        >
          {sections.map((section, idx) => (
            <Fragment key={section.key}>
              {idx > 0 && <hr className="menu-separator" />}
              {section.heading && (
                <div className="menu-section-label" aria-hidden="true">
                  {section.heading}
                </div>
              )}
              <div role="group" aria-label={section.groupLabel}>
                {section.options.map((opt) => {
                  const selected = opt.value === section.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      onPointerMove={(e) => {
                        const hit = document.elementFromPoint(e.clientX, e.clientY);
                        if (hit && e.currentTarget.contains(hit)) {
                          try {
                            (
                              e.currentTarget as HTMLButtonElement & {
                                focus: (o?: FocusOptions & { focusVisible?: boolean }) => void;
                              }
                            ).focus({ preventScroll: true, focusVisible: false });
                          } catch {
                            // ignore
                          }
                        }
                      }}
                      onClick={(e) => {
                        const fromPointer = e.detail > 0;
                        section.onSelect(opt.value);
                        closeAndRestore(fromPointer);
                      }}
                    >
                      {opt.icon && (
                        <span aria-hidden="true" className="inline-flex shrink-0">
                          {opt.icon}
                        </span>
                      )}
                      <span>{opt.label}</span>
                      {opt.hint && <span className="menu-hint">{opt.hint}</span>}
                    </button>
                  );
                })}
              </div>
            </Fragment>
          ))}
        </div>
      </div>
    </div>
  );
}

interface PreferencesBarProps {
  placement?: "topbar" | "sidebar" | "sidebar-collapsed";
}

export function PreferencesBar({ placement = "topbar" }: PreferencesBarProps) {
  const { choice: themeChoice, systemResolved, setChoice: setThemeChoice } = useTheme();
  const { preset: bgPreset, siteDefault: bgSiteDefault, customImageUrl, availablePresets, setPreset: setBgPreset } =
    useBackground();
  const { choice: langChoice, lang, systemLang, setChoice: setLangChoice, t } = useI18n();

  const themeIcon =
    themeChoice === "light" ? (
      <Sun className="h-3.5 w-3.5" />
    ) : themeChoice === "dark" ? (
      <Moon className="h-3.5 w-3.5" />
    ) : (
      <Monitor className="h-3.5 w-3.5" />
    );

  const themeTriggerLabel =
    themeChoice === "light"
      ? t("pref.theme.light")
      : themeChoice === "dark"
        ? t("pref.theme.dark")
        : t("pref.theme.system");

  const themeOptions: DropdownOption[] = [
    {
      value: "system",
      label: t("pref.theme.system"),
      hint:
        systemResolved === "dark"
          ? t("pref.theme.currentDark")
          : t("pref.theme.currentLight"),
      icon: <Monitor className="h-3.5 w-3.5" />
    },
    {
      value: "light",
      label: t("pref.theme.lightFull"),
      icon: <Sun className="h-3.5 w-3.5" />
    },
    {
      value: "dark",
      label: t("pref.theme.darkFull"),
      icon: <Moon className="h-3.5 w-3.5" />
    }
  ];

  const bgLabelKeys = {
    minimal: "pref.bg.minimal",
    orbital: "pref.bg.orbital",
    aurora: "pref.bg.aurora",
    dotgrid: "pref.bg.dotgrid",
    mesh: "pref.bg.mesh",
    custom: "pref.bg.custom"
  } as const;

  const bgOptions: DropdownOption[] = availablePresets.map((bg) => ({
    value: bg,
    label: t(bgLabelKeys[bg]),
    hint: bg === bgSiteDefault ? t("pref.bg.defaultBadge") : undefined,
    icon: (
      <span
        className="bg-swatch-preview"
        data-bg={bg}
        style={
          bg === "custom" && toSafeCssUrl(customImageUrl)
            ? { backgroundImage: toSafeCssUrl(customImageUrl) }
            : undefined
        }
      />
    )
  }));

  const appearanceSections: DropdownSection[] = [
    {
      key: "theme",
      heading: t("pref.themeSection"),
      groupLabel: t("pref.appearanceGroup"),
      options: themeOptions,
      value: themeChoice,
      onSelect: (next) => setThemeChoice(next as ThemeChoice)
    },
    {
      key: "background",
      heading: t("pref.backgroundSection"),
      groupLabel: t("pref.backgroundGroup"),
      options: bgOptions,
      value: bgPreset,
      onSelect: (next) => setBgPreset(next as BackgroundPreset)
    }
  ];

  const langTriggerLabel =
    lang === "zh" ? t("pref.lang.shortZh") : t("pref.lang.shortEn");

  const langSections: DropdownSection[] = [
    {
      key: "lang",
      groupLabel: t("pref.languageGroup"),
      options: [
        {
          value: "system",
          label: t("pref.lang.system"),
          hint: systemLang === "zh" ? t("pref.lang.shortZh") : t("pref.lang.shortEn")
        },
        {
          value: "zh",
          label: t("pref.lang.zh")
        },
        {
          value: "en",
          label: t("pref.lang.en")
        }
      ],
      value: langChoice,
      onSelect: (next) => setLangChoice(next as LangChoice)
    }
  ];

  const isSidebar = placement === "sidebar";
  const isSidebarCollapsed = placement === "sidebar-collapsed";

  return (
    <div
      className={
        isSidebarCollapsed
          ? "flex flex-col items-center gap-2"
          : isSidebar
            ? "flex items-center gap-2 w-full"
            : "inline-flex items-center gap-2"
      }
    >
      <DropdownMenu
        triggerIcon={themeIcon}
        triggerLabel={themeTriggerLabel}
        triggerAriaLabel={`${t("pref.appearance")}: ${themeTriggerLabel}`}
        sections={appearanceSections}
        align={isSidebar || isSidebarCollapsed ? "start" : "end"}
        placement={isSidebar || isSidebarCollapsed ? "top" : "bottom"}
        fullWidth={isSidebar}
        iconOnly={isSidebarCollapsed}
      />
      <DropdownMenu
        triggerIcon={<Globe className="h-3.5 w-3.5" />}
        triggerLabel={langTriggerLabel}
        triggerAriaLabel={`${t("pref.language")}: ${langTriggerLabel}`}
        sections={langSections}
        align={isSidebarCollapsed ? "start" : "end"}
        placement={isSidebar || isSidebarCollapsed ? "top" : "bottom"}
        fullWidth={isSidebar}
        iconOnly={isSidebarCollapsed}
      />
    </div>
  );
}

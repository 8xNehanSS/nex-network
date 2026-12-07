// Severity: a distinct shape per level so severity never rests on colour alone.

import type { ReactNode } from "react";
import { cx } from "./ui";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export const SEV_LABEL: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

const SEV_COLOR: Record<string, string> = {
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  low: "text-low",
  info: "text-low",
};

const SHAPES: Record<string, ReactNode> = {
  critical: <path d="M4 0h4l4 4v4l-4 4H4L0 8V4z" fill="currentColor" />,
  high: <path d="M6 0.5l6 11H0z" fill="currentColor" />,
  medium: <path d="M6 0l6 6-6 6-6-6z" fill="currentColor" />,
  low: <circle cx="6" cy="6" r="4.5" fill="none" stroke="currentColor" strokeWidth="2" />,
  info: <circle cx="6" cy="6" r="3" fill="currentColor" />,
};

/** The level's shape in its colour, 12px unless className sizes it. */
export function SevIcon({ sev, className }: { sev: string; className?: string }) {
  return (
    <svg viewBox="0 0 12 12" aria-hidden="true" className={cx("flex-none", className ?? "size-3", SEV_COLOR[sev])}>
      {SHAPES[sev] ?? SHAPES.info}
    </svg>
  );
}

/** Shape and label, or shape and any children. */
export function Sev({ sev, children, className, title }: { sev: string; children?: ReactNode; className?: string; title?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-1.5 whitespace-nowrap", className)} title={title}>
      <SevIcon sev={sev} />
      {children === undefined ? (SEV_LABEL[sev] ?? sev) : children}
    </span>
  );
}

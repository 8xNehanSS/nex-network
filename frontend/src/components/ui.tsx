// Shared building blocks. Variants never combine two utilities for the same
// property, so the result does not depend on stylesheet order.

import type { ButtonHTMLAttributes, HTMLAttributes, InputHTMLAttributes, ReactNode, Ref, TextareaHTMLAttributes } from "react";

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

// ---------- buttons ----------

type Variant = "default" | "primary" | "danger" | "ghost";

const BTN_VARIANT: Record<Variant, string> = {
  default: "bg-raised border-line text-ink hover:bg-hover hover:border-axis",
  primary: "bg-accent-strong border-accent-strong text-white hover:bg-accent-hover",
  danger: "bg-raised border-line text-ink hover:bg-hover hover:border-critical",
  ghost: "bg-transparent border-transparent text-ink-2 hover:bg-hover hover:text-ink",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  small?: boolean;
}

export function Button({ variant = "default", small, className, type = "button", ...rest }: ButtonProps) {
  return (
    <button
      type={type}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-ui border disabled:cursor-default disabled:opacity-45 [&_svg]:size-3.5",
        small ? "h-[26px] px-[9px] text-md" : "h-[30px] px-3",
        BTN_VARIANT[variant],
        className,
      )}
      {...rest}
    />
  );
}

// ---------- inputs ----------

const field = (invalid?: boolean, mono?: boolean) =>
  cx(
    "min-w-0 rounded-ui border bg-raised text-ink select-text focus:outline-none",
    invalid
      ? "border-critical shadow-[0_0_0_1px_var(--color-critical)]"
      : "border-line focus:border-accent focus:shadow-[0_0_0_1px_var(--color-accent)]",
    mono && "font-mono text-note",
  );

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean;
  mono?: boolean;
  ref?: Ref<HTMLInputElement>;
}

export function Input({ invalid, mono, className, ...rest }: InputProps) {
  return <input className={cx(field(invalid, mono), "h-[30px] px-2.5", className)} {...rest} />;
}

export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={cx(field(), "h-auto resize-y px-2.5 py-2 leading-normal", className)} {...rest} />;
}

/** A labelled checkbox. */
export function Check({ label, className, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: ReactNode }) {
  return (
    <label className={cx("inline-flex cursor-pointer items-center gap-2 text-ink", className)}>
      <input type="checkbox" className="m-0 size-[15px] accent-accent" {...rest} />
      {label}
    </label>
  );
}

/** An on/off switch drawn over a real checkbox. */
export function Switch(props: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <span className="relative inline-block h-[18px] w-[30px] flex-none">
      <input type="checkbox" className="peer absolute inset-0 m-0 cursor-pointer opacity-0" {...props} />
      <span
        className={cx(
          "pointer-events-none absolute inset-0 rounded-[9px] bg-track transition-[background] duration-150 ease-[ease]",
          "after:absolute after:top-[3px] after:left-[3px] after:size-3 after:rounded-full after:bg-ink-2 after:transition-[translate,background] after:duration-150 after:ease-[ease]",
          "peer-checked:bg-accent-strong peer-checked:after:translate-x-3 peer-checked:after:bg-white",
          "peer-focus-visible:outline-2 peer-focus-visible:outline-offset-2 peer-focus-visible:outline-accent",
        )}
      />
    </span>
  );
}

// ---------- segmented control ----------

export function Seg({ className, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return <div role="group" className={cx("inline-flex overflow-hidden rounded-ui border border-line", className)} {...rest} />;
}

export function SegButton({ pressed, className, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { pressed: boolean }) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      className={cx(
        "h-[26px] border-0 px-2.5 text-md hover:text-ink [&+&]:border-l [&+&]:border-line",
        pressed ? "bg-accent-wash text-ink" : "bg-raised text-ink-2",
        className,
      )}
      {...rest}
    />
  );
}

// ---------- panels ----------

export function Panel({ as: Tag = "section", className, ...rest }: HTMLAttributes<HTMLElement> & { as?: "section" | "div" | "aside" }) {
  return <Tag className={cx("min-w-0 rounded-ui border border-line bg-panel", className)} {...rest} />;
}

export function PanelHead({ title, sub, tools }: { title: ReactNode; sub?: ReactNode; tools?: ReactNode }) {
  return (
    <div className="flex items-baseline gap-2.5 px-3.5 pt-3">
      <h2 className="m-0 font-display text-title/[1.3] font-medium tracking-[0.01em]">{title}</h2>
      {sub != null && <span className="text-md text-ink-2">{sub}</span>}
      {tools && <div className="ml-auto flex items-center gap-1.5">{tools}</div>}
    </div>
  );
}

export function PanelBody({ className, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cx("px-3.5 pt-2.5 pb-3.5", className)} {...rest} />;
}

export function EmptyNote({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cx("text-ink-2", className ?? "px-1 py-[18px]")}>{children}</div>;
}

export function Toolbar({ className, ...rest }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cx("flex flex-wrap items-center gap-2", className)} {...rest} />;
}

/** Small grey text in a toolbar: counts and status. */
export function Info({ className, ...rest }: HTMLAttributes<HTMLSpanElement>) {
  return <span className={cx("text-md text-ink-2 tabular-nums", className)} {...rest} />;
}

// ---------- marks ----------

export type DotState = "idle" | "live" | "replay" | "error";

export function StateDot({ state, still }: { state: DotState; still?: boolean }) {
  return (
    <span
      className={cx(
        "size-2 flex-none rounded-full",
        state === "live" ? "bg-good" : state === "replay" ? "bg-accent" : state === "error" ? "bg-critical" : "bg-ink-3",
        state === "live" && !still && "animate-live motion-reduce:animate-none",
      )}
    />
  );
}

/** The warning triangle; cut is the colour of the surface behind it. */
export function WarnIcon({ className, cut }: { className?: string; cut?: string }) {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" className={className}>
      <path d="M8 1.5l7 12.5H1z" fill="currentColor" />
      {cut && <path d="M8 6v4M8 11.6v.1" stroke={cut} strokeWidth="1.6" strokeLinecap="round" />}
    </svg>
  );
}

/** A key-value list for details panes. Entries with an empty value are left out. */
export function KeyValues({ items, className }: { items: [string, ReactNode, boolean?][]; className?: string }) {
  return (
    <dl className={cx("m-0 grid grid-cols-[max-content_1fr] gap-x-3.5 gap-y-1.5 text-note select-text", className)}>
      {items
        .filter(([, v]) => v)
        .map(([k, v, mono]) => [
          <dt key={k + ":k"} className="text-ink-2">
            {k}
          </dt>,
          <dd key={k + ":v"} className={cx("m-0 wrap-anywhere", mono && "font-mono text-md")}>
            {v}
          </dd>,
        ])}
    </dl>
  );
}

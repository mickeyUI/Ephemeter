import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cn } from "@/utils/cn";

/** Dark-surface container card used across Ephemeter pages. */
export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("rounded-lg border border-zinc-800 bg-zinc-900/90 shadow-sm", className)}>{children}</div>;
}

type Tone = "green" | "red" | "amber" | "blue" | "slate";
const tones: Record<Tone, string> = {
  green: "bg-emerald-950/70 text-emerald-300 ring-emerald-700/50",
  red: "bg-red-950/70 text-red-300 ring-red-700/50",
  amber: "bg-amber-950/70 text-amber-300 ring-amber-700/50",
  blue: "bg-sky-950/70 text-sky-300 ring-sky-700/50",
  slate: "bg-zinc-800 text-zinc-300 ring-zinc-700",
};

/** Compact status pill with semantic tone styling for dark surfaces. */
export function Badge({ tone = "slate", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cn("inline-flex items-center gap-1 whitespace-nowrap rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset", tones[tone])}>
      {children}
    </span>
  );
}

interface BtnProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "danger" | "ghost" | "outline" | "success";
  size?: "sm" | "md";
}

/** Standard Ephemeter button supporting semantic variants and compact sizing. */
export function Btn({ variant = "outline", size = "md", className, ...p }: BtnProps) {
  const v = {
    primary: "bg-indigo-600 text-white hover:bg-indigo-500 border-transparent",
    danger: "bg-red-600 text-white hover:bg-red-500 border-transparent",
    success: "bg-emerald-600 text-white hover:bg-emerald-500 border-transparent",
    outline: "bg-zinc-900 text-zinc-200 hover:bg-zinc-800 border-zinc-700",
    ghost: "bg-transparent text-zinc-300 hover:bg-zinc-800 border-transparent",
  }[variant];
  return (
    <button
      {...p}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-md border font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        size === "sm" ? "px-2.5 py-1 text-xs" : "px-3.5 py-2 text-sm",
        v,
        className,
      )}
    />
  );
}

/** Centered modal dialog overlay rendered on a dark surface. */
export function Modal({ title, children, onClose, footer }: { title: string; children: ReactNode; onClose: () => void; footer: ReactNode }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onMouseDown={onClose}>
      <div className="w-full max-w-lg rounded-xl border border-zinc-800 bg-zinc-900 shadow-2xl" onMouseDown={(e) => e.stopPropagation()}>
        <div className="border-b border-zinc-800 px-5 py-4 text-base font-semibold text-zinc-100">{title}</div>
        <div className="space-y-3 px-5 py-4 text-sm text-zinc-300">{children}</div>
        <div className="flex justify-end gap-2 rounded-b-xl border-t border-zinc-800 bg-zinc-950/60 px-5 py-3">{footer}</div>
      </div>
    </div>
  );
}

/** Standard page title header with optional subtitle and right-aligned actions. */
export function PageHeader({ title, subtitle, right }: { title: string; subtitle?: string; right?: ReactNode }) {
  return (
    <div className="mb-5 flex items-start justify-between gap-4">
      <div>
        <h1 className="text-xl font-semibold text-zinc-100">{title}</h1>
        {subtitle && <p className="mt-0.5 text-sm text-zinc-400">{subtitle}</p>}
      </div>
      {right}
    </div>
  );
}

/** Empty-state message block used inside tables and panels. */
export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-6 py-12 text-center text-sm text-zinc-500">{children}</div>;
}

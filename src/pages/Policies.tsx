import { Badge, Card, PageHeader } from "@/components/ui";

const MODES = [
  {
    name: "Ultimate Lockdown",
    summary: "Default-deny. Only explicitly allowed applications and domains can connect; background connections blocked.",
  },
  {
    name: "Controlled",
    summary: "Default operating mode. Applications follow explicit permissions, domain rules, and optional data allocations.",
  },
  {
    name: "Auto",
    summary: "Monitor permitted apps, alert on unusually high rolling usage, and intervene only per configured rules.",
  },
  {
    name: "Custom",
    summary: "Combine application permissions, domain filters, budgets, and foreground-only rules under one policy engine.",
  },
];

/**
 * Placeholder view for operating modes, global kill switch, and foreground-only
 * access rules. Intentionally shows no interactive mock switches before the
 * central Rust policy engine enforces them.
 */
export function Policies() {
  return (
    <div>
      <PageHeader
        title="Policies"
        subtitle="Operating modes, global kill switch, domain filtering defaults, and foreground-only rules."
        right={<Badge tone="amber">Pending Stage 8–10</Badge>}
      />

      <div className="grid gap-4 md:grid-cols-2">
        {MODES.map((m) => (
          <Card key={m.name} className="p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">{m.name}</h2>
              <Badge tone="slate">Not wired yet</Badge>
            </div>
            <p className="mt-2 text-xs text-zinc-400">{m.summary}</p>
          </Card>
        ))}
      </div>

      <Card className="mt-4 p-5">
        <h2 className="text-sm font-semibold text-zinc-100">Schema foundation complete</h2>
        <p className="mt-2 text-sm text-zinc-400">
          Schema migration v2 adds <code className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-200">policy_configs</code> (seeded with{" "}
          <code className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-200">operating_mode = "controlled"</code>),{" "}
          <code className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-200">application_permissions</code>, and{" "}
          <code className="rounded bg-zinc-800 px-1.5 py-0.5 text-xs text-zinc-200">domain_rules</code>. Enforcement switches will be enabled once the central policy engine
          and WFP global/domain rules are implemented in the service.
        </p>
      </Card>
    </div>
  );
}

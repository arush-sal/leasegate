import { ArrowRight, BadgeCheck, Clock3, ScrollText } from "lucide-react";
import type { Meta } from "@/api/client";
import { Logo } from "@/app/Logo";
import { Alert } from "@/components/ui/alert";
import { buttonVariants } from "@/components/ui/button";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { loginError } from "@/lib/login-error";
import { cn } from "@/lib/utils";

const points = [
  [BadgeCheck, "Approvals checked by policy and an independent guard"],
  [Clock3, "Expiry is revocation, verified against the provider"],
  [ScrollText, "Full audit trail for every decision"],
] as const;
const lifecycle = [
  ["Requested", "bg-pending"],
  ["Approved", "bg-info"],
  ["Verified active", "bg-success"],
  ["Revoked", "bg-neutral"],
] as const;
const devAccounts = [
  ["alice@example.com", "admin, approver"],
  ["bob@example.com", "requester"],
  ["carol@example.com", "auditor"],
] as const;

export function Login({ meta }: { meta: Meta | null }) {
  // Only allow-listed codes render (lib/login-error); arbitrary ?error= input is never echoed.
  const error = loginError(new URLSearchParams(window.location.search).get("error"));
  return (
    <div className="grid min-h-dvh lg:grid-cols-2">
      <section aria-label="About LeaseGate" className="relative hidden flex-col justify-between overflow-hidden border-r border-border bg-muted px-14 py-12 lg:flex">
        <div aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_top_left,var(--accent),transparent_60%)]" />
        <div aria-hidden className="pointer-events-none absolute inset-0 bg-[linear-gradient(to_right,var(--border)_1px,transparent_1px),linear-gradient(to_bottom,var(--border)_1px,transparent_1px)] bg-[size:48px_48px] opacity-40 [mask-image:radial-gradient(ellipse_at_center,black,transparent_75%)]" />
        <Logo className="relative" />
        <div className="relative max-w-md space-y-6">
          <h1 className="text-4xl leading-tight font-bold tracking-tight">
            Time-bound access.
            <br />
            <span className="text-primary">Verified control.</span>
          </h1>
          <p className="text-base leading-relaxed text-muted-foreground">Request temporary access to AWS, EKS and GitHub. Every grant is approved, applied, verified and revoked on schedule.</p>
          <ul className="space-y-3">
            {points.map(([Icon, text]) => (
              <li key={text} className="flex items-center gap-3 text-sm">
                <span className="flex size-7 items-center justify-center rounded-md border border-border bg-card text-success shadow-xs">
                  <Icon aria-hidden className="size-4" />
                </span>
                {text}
              </li>
            ))}
          </ul>
          <ol aria-label="Grant lifecycle" className="flex items-center gap-2 rounded-xl border border-border bg-card/70 p-3 text-xs shadow-xs">
            {lifecycle.map(([label, dot], i) => (
              <li key={label} className="flex items-center gap-2">
                {i > 0 && <ArrowRight aria-hidden className="size-3 text-muted-foreground" />}
                <span className="flex items-center gap-1.5 font-medium whitespace-nowrap">
                  <span aria-hidden className={cn("size-2 rounded-full", dot)} />
                  {label}
                </span>
              </li>
            ))}
          </ol>
        </div>
        <p className="relative text-xs text-muted-foreground">Least privilege, for exactly as long as it is needed.</p>
      </section>
      <div className="flex flex-col">
        <header className="flex items-center justify-between p-4 sm:p-6 lg:justify-end">
          <Logo className="lg:hidden" />
          <ThemeToggle />
        </header>
        <main id="content" className="flex flex-1 items-center justify-center px-4 pb-16 sm:px-8">
          <section aria-label="Sign in" className="w-full max-w-sm space-y-6">
            <div className="space-y-2">
              <h2 className="text-2xl font-semibold tracking-tight">Sign in to LeaseGate</h2>
              <p className="text-sm text-muted-foreground">Use your organization's single sign-on to request and review access.</p>
            </div>
            {error && <Alert tone="danger" role="alert">{error}</Alert>}
            <a className={cn(buttonVariants({ size: "lg" }), "w-full no-underline")} href={`/auth/login?${new URLSearchParams({ return_to: window.location.pathname + window.location.search })}`}>
              Sign in with SSO
              <ArrowRight aria-hidden />
            </a>
            {meta?.env === "dev" && (
              <aside aria-label="Development accounts" className="space-y-2.5 rounded-lg border border-dashed border-input p-4 text-sm">
                <h3 className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">Development accounts</h3>
                <dl className="space-y-1.5">
                  {devAccounts.map(([email, roles]) => (
                    <div key={email} className="flex justify-between gap-4">
                      <dt className="font-mono text-[0.8125rem]">{email}</dt>
                      <dd className="text-muted-foreground">{roles}</dd>
                    </div>
                  ))}
                </dl>
                <p className="text-muted-foreground">
                  Password for all accounts: <code className="text-foreground">password</code>
                </p>
              </aside>
            )}
          </section>
        </main>
      </div>
    </div>
  );
}

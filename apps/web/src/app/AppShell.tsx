import { Bell, BookOpen, CheckSquare, FileText, KeyRound, LayoutDashboard, LogOut, Menu, ScrollText, Settings, ShieldHalf, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { api, qs, type Schemas } from "@/api/client";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { ThemeToggle } from "@/components/ui/theme-toggle";
import { Tooltip } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import { useMe, useRoles, useSession } from "./session";
import { Logo } from "./Logo";

type Item = { to: string; label: string; icon: LucideIcon; end?: boolean; badge?: number | string };

function NavItem({ to, label, icon: Icon, end, badge, onNavigate }: Item & { onNavigate?: () => void }) {
  const link = (
    <NavLink
      to={to}
      end={end}
      onClick={onNavigate}
      className={({ isActive }) =>
        cn(
          "group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm font-medium text-muted-foreground transition-colors hover:bg-muted-strong hover:text-foreground",
          isActive && "bg-accent text-accent-foreground hover:bg-accent hover:text-accent-foreground",
        )
      }
    >
      <Icon aria-hidden className="size-4 shrink-0" />
      <span className="flex-1">{label}</span>
      {badge ? (
        <>
          <span aria-hidden className="rounded-full bg-primary px-2 py-px text-xs font-semibold text-primary-foreground">{badge}</span>
          <span className="sr-only">, {badge} pending</span>
        </>
      ) : null}
    </NavLink>
  );
  // The mobile drawer (onNavigate) is a top-layer <dialog> that would hide a portalled tooltip.
  return onNavigate ? link : <Tooltip content={label} side="right">{link}</Tooltip>;
}

// Pending-approval count for the nav badge: first page only ("25+" when more exist). Refreshed on navigation.
function usePendingCount(enabled: boolean) {
  const { pathname } = useLocation();
  const [count, setCount] = useState<string | undefined>();
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    api<Schemas["RequestPage"]>("GET", "/api/v1/requests" + qs({ status: "PENDING_APPROVAL" }))
      .then((p) => {
        const n = p.items.filter((r) => r.status === "PENDING_APPROVAL").length;
        if (live) setCount(n ? `${n}${p.next_cursor ? "+" : ""}` : undefined);
      })
      .catch(() => {}); // the badge is a hint; the Approvals page reports errors
    return () => { live = false; };
  }, [enabled, pathname]);
  return count;
}

const roleNames: Record<string, string> = { requester: "Requester", approver: "Approver", admin: "Admin", auditor: "Auditor", self_approver: "Self-approver" };

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const me = useMe();
  const roles = useRoles();
  const { signOut, signingOut } = useSession();
  const pending = usePendingCount(roles.approver);
  const main: Item[] = [
    { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
    { to: "/requests", label: roles.requester ? "My requests" : "Requests", icon: FileText },
    ...(roles.approver ? [{ to: "/approvals", label: "Approvals", icon: CheckSquare, badge: pending }] : []),
    { to: "/grants", label: "Grants", icon: KeyRound },
    ...(roles.auditor ? [{ to: "/catalog", label: "Catalog", icon: BookOpen }] : []),
  ];
  const governance: Item[] = roles.admin || roles.auditor ? [{ to: "/audit", label: "Audit", icon: ScrollText }, { to: "/admin", label: "Admin", icon: ShieldHalf }] : [];
  const personal: Item[] = [{ to: "/notifications", label: "Notifications", icon: Bell }, { to: "/settings", label: "Settings", icon: Settings }];
  return (
    <div className="flex h-full flex-col gap-1">
      <nav aria-label="Main" className="flex flex-1 flex-col gap-0.5">
        {main.map((i) => <NavItem key={i.to} {...i} onNavigate={onNavigate} />)}
        {governance.length > 0 && (
          <>
            <p className="mt-5 mb-1 px-2.5 text-[0.6875rem] font-semibold tracking-wider text-muted-foreground uppercase">Governance</p>
            {governance.map((i) => <NavItem key={i.to} {...i} onNavigate={onNavigate} />)}
          </>
        )}
        <div className="my-3 h-px bg-border" />
        {personal.map((i) => <NavItem key={i.to} {...i} onNavigate={onNavigate} />)}
      </nav>
      <section aria-label="Account" className="mt-4 space-y-3 border-t border-border pt-4">
        <div className="flex items-center gap-3 px-1">
          <span aria-hidden className="flex size-9 shrink-0 items-center justify-center rounded-full bg-accent text-sm font-semibold text-accent-foreground uppercase">{me.email.charAt(0)}</span>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium" title={me.email}>{me.email}</p>
            <p className="truncate text-xs text-muted-foreground">{me.roles.map((r) => roleNames[r] ?? r).join(" · ")}</p>
          </div>
          <Button variant="ghost" size="icon-sm" aria-label={signingOut ? "Logging out..." : "Log out"} title="Log out" disabled={signingOut} onClick={() => void signOut()}>
            <LogOut />
          </Button>
        </div>
        <ThemeToggle className="w-full justify-between" />
      </section>
    </div>
  );
}

export function AppShell() {
  const { logoutError } = useSession();
  const [navOpen, setNavOpen] = useState(false);
  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[16rem_minmax(0,1fr)]">
      <a href="#content" className="sr-only z-50 rounded-md bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:top-3 focus:left-3">Skip to content</a>
      {/* Column wrapper paints the sidebar background for the full page height; the aside itself stays sticky. */}
      <div className="hidden border-r border-border bg-muted lg:block">
        <aside aria-label="Sidebar" className="sticky top-0 flex h-dvh flex-col overflow-y-auto px-3 py-5">
          <Logo className="mb-6 px-2" />
          <Sidebar />
        </aside>
      </div>
      <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-border bg-background/90 px-4 backdrop-blur lg:hidden">
        <Logo />
        <Button variant="ghost" size="icon" aria-label="Open navigation" aria-expanded={navOpen} onClick={() => setNavOpen(true)}>
          <Menu />
        </Button>
      </header>
      <Dialog side="left" open={navOpen} onOpenChange={setNavOpen} title={<Logo />}>
        <Sidebar onNavigate={() => setNavOpen(false)} />
      </Dialog>
      <main id="content" tabIndex={-1} className="min-w-0 px-4 py-6 focus:outline-none sm:px-8 lg:py-8">
        <div className="mx-auto max-w-6xl space-y-6">
          {logoutError && <Alert tone="danger" role="alert">Log out failed. You are still signed in; try again.</Alert>}
          <Outlet />
        </div>
      </main>
    </div>
  );
}

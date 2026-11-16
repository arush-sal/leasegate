import { ShieldAlert, ServerCrash, SearchX } from "lucide-react";
import type { ReactNode } from "react";
import { Navigate, Outlet, Route, Routes, useLocation } from "react-router";
import { Login } from "@/components/login/Login";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import type { Roles } from "@/lib/roles";
import { AdminPage } from "@/routes/admin";
import { ApprovalDetailPage, ApprovalsPage } from "@/routes/approvals";
import { AuditPage } from "@/routes/audit";
import { GrantDetailPage, GrantsPage } from "@/routes/grants";
import { NotificationsPage } from "@/routes/notifications";
import { CatalogPage, DashboardPage, MyRequestsPage, NewRequestPage, RequestDetailPage } from "@/routes/requests";
import { SettingsPage } from "@/routes/settings";
import { AppShell } from "./AppShell";
import { useRoles, useSession } from "./session";

// Route guard: renders children only when the user has one of the capabilities; the server still enforces.
function RequireRole({ any }: { any: (keyof Roles)[] }) {
  const roles = useRoles();
  return any.some((r) => roles[r]) ? <Outlet /> : <EmptyState icon={ShieldAlert} title="You don't have access to this page" description="Your roles do not include this area. Ask an administrator if you need it." />;
}

// "/" also receives the GitHub OAuth callback (?github_link=callback&code&state): hand it to the GitHub request form.
function Home() {
  const { search } = useLocation();
  return new URLSearchParams(search).get("github_link") === "callback" ? <Navigate to={`/requests/new${search}`} replace /> : <DashboardPage />;
}

function FullPage({ children }: { children: ReactNode }) {
  return <main id="content" className="flex min-h-dvh items-center justify-center p-6">{children}</main>;
}

export function AppRoutes() {
  const { session, meta, retry } = useSession();
  if (session.state === "loading")
    return (
      <FullPage>
        <div className="w-full max-w-md space-y-3" aria-busy="true">
          <span className="sr-only">Loading...</span>
          <Skeleton className="h-8 w-40" />
          <Skeleton className="h-4 w-full" />
          <Skeleton className="h-4 w-2/3" />
        </div>
      </FullPage>
    );
  if (session.state === "error")
    return (
      <FullPage>
        <div role="alert" className="w-full max-w-md">
          <EmptyState icon={ServerCrash} title={`Backend unreachable: ${session.msg}`} description="LeaseGate could not reach its API. Check your connection and try again." action={<Button onClick={retry}>Retry</Button>} />
        </div>
      </FullPage>
    );
  if (session.state === "out")
    return (
      <Routes>
        <Route path="/login" element={<Login meta={meta} />} />
        {/* ponytail: deep links are not resumed after SSO (the backend callback always lands on /). */}
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  return (
    <Routes>
      <Route path="/login" element={<Navigate to="/" replace />} />
      <Route element={<AppShell />}>
        <Route index element={<Home />} />
        <Route path="requests" element={<MyRequestsPage />} />
        <Route element={<RequireRole any={["requester"]} />}>
          <Route path="requests/new" element={<NewRequestPage />} />
        </Route>
        <Route path="requests/:id" element={<RequestDetailPage />} />
        <Route element={<RequireRole any={["auditor"]} />}>
          <Route path="catalog" element={<CatalogPage />} />
        </Route>
        <Route element={<RequireRole any={["approver"]} />}>
          <Route path="approvals" element={<ApprovalsPage />} />
          <Route path="approvals/:id" element={<ApprovalDetailPage />} />
        </Route>
        <Route path="grants" element={<GrantsPage />} />
        <Route path="grants/:id" element={<GrantDetailPage />} />
        <Route element={<RequireRole any={["admin", "auditor"]} />}>
          <Route path="audit" element={<AuditPage />} />
          <Route path="admin/*" element={<AdminPage />} />
        </Route>
        <Route path="settings" element={<SettingsPage />} />
        <Route path="notifications" element={<NotificationsPage />} />
        <Route path="*" element={<EmptyState icon={SearchX} title="Page not found" description="The address may be mistyped, or the item no longer exists." />} />
      </Route>
    </Routes>
  );
}

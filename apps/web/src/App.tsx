import { useCallback, useEffect, useRef, useState } from "react";
import { getMe, getMeta, listRequests, logout, type Meta, type LeaseRequest, type Me } from "@/api/client";
import { Button } from "@/components/ui/button";
import { statusLabel } from "@/lib/status";
import { IdentityMappings } from "@/components/admin/IdentityMappings";
import { ResourceSelection } from "@/components/admin/ResourceSelection";
import { Scopes } from "@/components/admin/Scopes";
import { EksClusters } from "@/components/admin/EksClusters";
import { EksRequestForm } from "@/components/eks/EksRequestForm";
import { Grants } from "@/components/iam/Grants";
import { IamRequestForm } from "@/components/iam/IamRequestForm";
import { RequestDetail } from "@/components/iam/RequestDetail";

import { GitHubLink } from "@/components/github/GitHubLink";
import { GitHubRequestForm } from "@/components/github/GitHubRequestForm";
import { GitHubOrgs } from "@/components/admin/GitHubOrgs";
import { DriftEvents } from "@/components/admin/DriftEvents";

import { Catalog, Approvals, Audit, ProtectedResources, Config, Notifications, Settings } from "@/components/portal/Portal";

import { Login } from "@/components/login/Login";
import { MockRequestForm } from "@/components/mock/MockRequestForm";

type Session = { state: "loading" } | { state: "out" } | { state: "in"; me: Me } | { state: "error"; msg: string };

export default function App() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [submitted, setSubmitted] = useState("");
  const metaRequest = useRef<Promise<Meta | null> | null>(null);
  useEffect(() => {
    let live = true;
    metaRequest.current ??= getMeta();
    void metaRequest.current.then(m => { if (live) setMeta(m); });
    return () => { live = false; };
  }, []);
  const [session, setSession] = useState<Session>({ state: "loading" });
  // null = still loading, so "No requests." is never shown before the list arrives.
  const [requests, setRequests] = useState<LeaseRequest[] | null>(null);
  const [listError, setListError] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [logoutError, setLogoutError] = useState(false);
  const [view, setView] = useState<"list" | "catalog" | "approvals" | "grants" | "audit" | "settings" | "notifications" | "new" | "new-eks" | "new-github" | "new-mock" | "admin" | { request: string }>(() => new URLSearchParams(window.location.search).get("github_link") === "callback" ? "new-github" : "list");

  const [githubCallback, setGithubCallback] = useState(() => new URLSearchParams(window.location.search).get("github_link") === "callback");
  const githubReady = useCallback(() => setGithubCallback(false), []);

  const load = useCallback(async (live: () => boolean) => {
    try {
      const items = await listRequests();
      if (!live()) return;
      if (items === null) return setSession({ state: "out" }); // session expired
      setListError(false);
      setRequests(items);
    } catch {
      if (live()) setListError(true);
    }
  }, []);

  useEffect(() => {
    let live = true;
    getMe()
      .then(async (me) => {
        if (!live) return;
        if (!me) return setSession({ state: "out" });
        if (window.location.pathname === "/login") window.history.replaceState(null, "", "/");
        setSession({ state: "in", me });
        await load(() => live);
      })
      .catch((e) => live && setSession({ state: "error", msg: e instanceof Error ? e.message : "request failed" }));
    return () => {
      live = false;
    };
  }, [load]);

  const signOut = useCallback(async () => {
    if (session.state !== "in") return;
    setSigningOut(true);
    setLogoutError(false);
    try {
      await logout(session.me.csrf_token);
      setSubmitted("");
      setRequests(null);
      setSession({ state: "out" });
    } catch {
      setLogoutError(true); // stay signed in: the server session may still be live
    } finally {
      setSigningOut(false);
    }
  }, [session]);

  const auditor = session.state === "in" && session.me.roles.includes("auditor");
  const admin = session.state === "in" && session.me.roles.includes("admin");
  const approver = session.state === "in" && !auditor && session.me.roles.some(r => r === "approver" || r === "self_approver");
  return (
    <div className="mx-auto max-w-5xl p-4 sm:p-8 font-sans">
      <a href="#content" className="sr-only focus:not-sr-only focus:block">Skip to content</a>
      <header className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">LeaseGate</h1>
        {session.state === "in" && (
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <span>{session.me.email}</span>
            <span className="text-neutral-600">{session.me.roles.join(", ")}</span>
            <Button variant="outline" disabled={signingOut} onClick={() => void signOut()}>
              {signingOut ? "Logging out..." : "Log out"}
            </Button>
          </div>
        )}
      </header>
      {logoutError && (
        <p className="mt-4" role="alert">
          Log out failed. You are still signed in; try again.
        </p>
      )}
      <p className="text-neutral-600">Time-bound access. Verified control.</p>
      {session.state === "loading" && <p className="mt-6">Loading...</p>}
      {session.state === "error" && (
        <p className="mt-6" role="alert">
          Backend unreachable: {session.msg}
        </p>
      )}
      {session.state === "in" && (
        <nav className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-4" aria-label="Sections">
          {([['list', 'Requests'], ['catalog', 'Catalog'], ...(approver ? [['approvals', 'Approvals']] : []), ['grants', 'Grants'], ...(admin || auditor ? [['audit', 'Audit'], ['admin', 'Admin']] : []), ['settings', 'Settings'], ['notifications', 'Notifications']] as [typeof view, string][]).map(([key, label]) => <Button key={label} variant="outline" aria-current={view === key ? 'page' : undefined} onClick={() => setView(key)}>{label}</Button>)}
        </nav>
      )}
      <main id="content" tabIndex={-1} className="mt-6 min-w-0 space-y-4">
      {(session.state === "out" || (window.location.pathname === "/login" && session.state !== "in")) && <Login meta={meta} />}
      {session.state === "in" && view === "list" && submitted && <div role="status">Request submitted: {submitted}. <Button variant="outline" onClick={() => setView({ request: submitted })}>Open request {submitted}</Button></div>}
      {session.state === "in" && (view === "list" || view === "catalog") && !auditor && <div className="grid grid-cols-1 gap-2 sm:grid-cols-3" aria-label="Provider request forms">
        {meta?.providers_mode === "mock" && <Button variant="outline" onClick={() => setView("new-mock")}>New mock request</Button>}
        <Button variant="outline" onClick={() => setView("new")}>New AWS request</Button>
        <Button variant="outline" onClick={() => setView("new-eks")}>New EKS request</Button>
        <Button variant="outline" onClick={() => setView("new-github")}>New GitHub request</Button>
      </div>}
      {session.state === "in" && view === "catalog" && <Catalog csrf={session.me.csrf_token} admin={admin && !auditor} readOnly={auditor} />}
      {session.state === "in" && view === "approvals" && approver && <Approvals csrf={session.me.csrf_token} />}
      {session.state === "in" && view === "grants" && <section aria-label="Grants"><h2>Grants</h2><Grants csrf={session.me.csrf_token} canManage={!auditor} /></section>}
      {session.state === "in" && view === "audit" && (admin || auditor) && <Audit />}
      {session.state === "in" && view === "settings" && <Settings csrf={session.me.csrf_token} />}
      {session.state === "in" && view === "notifications" && <Notifications />}

      {session.state === "in" && view === "new-mock" && !auditor && <MockRequestForm csrf={session.me.csrf_token} onDone={id => { setSubmitted(id); setView("list"); void load(() => true); }} />}
      {session.state === "in" && view === "new" && !auditor && (
        <IamRequestForm
          me={session.me}
          onDone={() => {
            setView("list");
            void load(() => true);
          }}
        />
      )}
      {session.state === "in" && view === "new-eks" && !auditor && (
        <EksRequestForm
          csrf={session.me.csrf_token}
          onDone={() => {
            setView("list");
            void load(() => true);
          }}
        />
      )}
      {session.state === "in" && view === "new-github" && !auditor && (
        <>
          <GitHubLink csrf={session.me.csrf_token} onReady={githubReady} />
          {!githubCallback && <GitHubRequestForm csrf={session.me.csrf_token} onDone={() => { setView("list"); void load(() => true); }} />}
        </>
      )}
      {session.state === "in" && view === "admin" && (admin || auditor) && (
        <div className="mt-4 space-y-6">
          <ProtectedResources />
          {admin && !auditor && <>
          <Config />
          <Scopes csrf={session.me.csrf_token} />
          <EksClusters csrf={session.me.csrf_token} />
          <GitHubOrgs csrf={session.me.csrf_token} />
          <DriftEvents csrf={session.me.csrf_token} />
          <ResourceSelection csrf={session.me.csrf_token} />
          <IdentityMappings csrf={session.me.csrf_token} />
          </>}
        </div>
      )}
      {session.state === "in" && typeof view === "object" && (
        <RequestDetail
          id={view.request}
          csrf={session.me.csrf_token}
          canApprove={approver}
          canCancel={!auditor && (admin || requests?.find(r => r.id === view.request)?.requester_id === session.me.identity_id)}
          onBack={() => setView("list")}
        />
      )}
      {session.state === "in" && view === "list" && (
        <section className="mt-6" aria-label="Requests">
          <h2 className="text-lg font-medium">Requests</h2>
          <Button variant="outline" onClick={() => void load(() => true)}>Refresh requests</Button>
          {listError ? (
            <div role="alert">
              <p>Could not load requests.</p>
              <Button variant="outline" onClick={() => void load(() => true)}>
                Retry
              </Button>
            </div>
          ) : requests === null ? (
            <p className="text-neutral-600">Loading requests...</p>
          ) : requests.length === 0 ? (
            <p className="text-neutral-600">No requests.</p>
          ) : (
            <ul className="divide-y divide-neutral-200 rounded-lg border border-neutral-200">
              {requests.map((r) => (
                <li key={r.id} className="flex justify-between p-3">
                  <button className="font-mono text-sm underline" onClick={() => setView({ request: r.id })}>{r.id}</button>
                  <span>{statusLabel(r.status)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
      </main>
    </div>
  );
}

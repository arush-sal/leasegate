import { useCallback, useEffect, useState } from "react";
import { getMe, listRequests, logout, type LeaseRequest, type Me } from "@/api/client";
import { Button } from "@/components/ui/button";
import { statusLabel } from "@/lib/status";

type Session = { state: "loading" } | { state: "out" } | { state: "in"; me: Me } | { state: "error"; msg: string };

export default function App() {
  const [session, setSession] = useState<Session>({ state: "loading" });
  const [requests, setRequests] = useState<LeaseRequest[]>([]);

  useEffect(() => {
    let live = true;
    getMe()
      .then(async (me) => {
        if (!live) return;
        if (!me) return setSession({ state: "out" });
        setSession({ state: "in", me });
        setRequests(await listRequests());
      })
      .catch((e) => live && setSession({ state: "error", msg: e instanceof Error ? e.message : "request failed" }));
    return () => {
      live = false;
    };
  }, []);

  const signOut = useCallback(async () => {
    if (session.state !== "in") return;
    await logout(session.me.csrf_token);
    setRequests([]);
    setSession({ state: "out" });
  }, [session]);

  return (
    <main className="mx-auto max-w-2xl p-8 font-sans">
      <header className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold">LeaseGate</h1>
        {session.state === "in" && (
          <div className="flex items-center gap-3 text-sm">
            <span>{session.me.email}</span>
            <span className="text-neutral-600">{session.me.roles.join(", ")}</span>
            <Button variant="outline" onClick={() => void signOut()}>
              Log out
            </Button>
          </div>
        )}
      </header>
      <p className="text-neutral-600">Time-bound access. Verified control.</p>
      {session.state === "loading" && <p className="mt-6">Loading...</p>}
      {session.state === "error" && (
        <p className="mt-6" role="alert">
          Backend unreachable: {session.msg}
        </p>
      )}
      {session.state === "out" && (
        <p className="mt-6">
          <a className="underline" href="/auth/login">
            Sign in
          </a>
        </p>
      )}
      {session.state === "in" && (
        <section className="mt-6" aria-label="Requests">
          <h2 className="text-lg font-medium">Requests</h2>
          {requests.length === 0 ? (
            <p className="text-neutral-600">No requests.</p>
          ) : (
            <ul className="divide-y divide-neutral-200 rounded-lg border border-neutral-200">
              {requests.map((r) => (
                <li key={r.id} className="flex justify-between p-3">
                  <span className="font-mono text-sm">{r.id}</span>
                  <span>{statusLabel(r.status)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </main>
  );
}

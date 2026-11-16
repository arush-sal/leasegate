import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { getMe, getMeta, logout, type Me, type Meta } from "@/api/client";
import { rolesOf } from "@/lib/roles";

export type SessionState = { state: "loading" } | { state: "out" } | { state: "in"; me: Me } | { state: "error"; msg: string };
type SessionValue = {
  session: SessionState;
  meta: Meta | null;
  signingOut: boolean;
  logoutError: boolean;
  signOut: () => Promise<void>;
  // Call when any API read returns 401: the server session is gone.
  expire: () => void;
  retry: () => void;
};
const Ctx = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [meta, setMeta] = useState<Meta | null>(null);
  const metaRequest = useRef<Promise<Meta | null> | null>(null);
  useEffect(() => {
    let live = true;
    metaRequest.current ??= getMeta();
    void metaRequest.current.then((m) => live && setMeta(m));
    return () => { live = false; };
  }, []);

  const [session, setSession] = useState<SessionState>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    getMe()
      .then((me) => live && setSession(me ? { state: "in", me } : { state: "out" }))
      .catch((e) => live && setSession({ state: "error", msg: e instanceof Error ? e.message : "request failed" }));
    return () => { live = false; };
  }, [attempt]);

  const [signingOut, setSigningOut] = useState(false);
  const [logoutError, setLogoutError] = useState(false);
  const signOut = useCallback(async () => {
    if (session.state !== "in") return;
    setSigningOut(true);
    setLogoutError(false);
    try {
      await logout(session.me.csrf_token);
      setSession({ state: "out" });
    } catch {
      setLogoutError(true); // stay signed in: the server session may still be live
    } finally {
      setSigningOut(false);
    }
  }, [session]);
  const expire = useCallback(() => setSession({ state: "out" }), []);
  const retry = useCallback(() => { setSession({ state: "loading" }); setAttempt((a) => a + 1); }, []);

  const value = useMemo(() => ({ session, meta, signingOut, logoutError, signOut, expire, retry }), [session, meta, signingOut, logoutError, signOut, expire, retry]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession() {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}
// Signed-in user. Only valid under the authenticated route tree (AppShell).
export function useMe(): Me {
  const { session } = useSession();
  if (session.state !== "in") throw new Error("useMe outside a signed-in route");
  return session.me;
}
export const useMeta = () => useSession().meta;
export const useRoles = () => rolesOf(useMe().roles);

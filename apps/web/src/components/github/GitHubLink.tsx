import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { SkeletonRows } from "../ui/skeleton";
import { errorText } from "@/lib/errors";
import { useEffect, useRef, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

export function GitHubLink({ csrf, onReady, assign = (url: string) => window.location.assign(url) }: { csrf: string; onReady?: () => void; assign?: (url: string) => void }) {
  const [link, setLink] = useState<Schemas["GitHubLink"] | null>(null);
  const [err, setErr] = useState("");
  const completion = useRef<Promise<string> | null>(null);
  useEffect(() => {
    let live = true;
    const load = async () => {
      if (!completion.current) {
        completion.current = (async () => {
          const query = new URLSearchParams(window.location.search);
          if (query.get("github_link") !== "callback") return "";
          try {
            const code = query.get("code");
            const state = query.get("state");
            if (!code || !state) throw new Error("Missing GitHub callback code or state");
            await api("POST", "/api/v1/github/link/complete", { csrf, body: { code, state } satisfies Schemas["GitHubLinkComplete"] });
            return "";
          } catch (e) {
            return e instanceof ApiError && e.status === 409 ? "That GitHub account is linked to another user" : errorText(e);
          } finally {
            window.history.replaceState(window.history.state, "", window.location.pathname + window.location.hash);
          }
        })();
      }
      const message = await completion.current;
      if (!live) return;
      if (message) setErr(message);
      try {
        const result = await api<Schemas["GitHubLink"]>("GET", "/api/v1/github/link");
        if (live) setLink(result);
      } catch (e) { if (live) setErr(errorText(e)); }
      finally { if (live) onReady?.(); }
    };
    void load();
    return () => { live = false; };
  }, [csrf, onReady]);
  const start = async () => {
    setErr("");
    try { const result = await api<Schemas["GitHubLinkStart"]>("GET", "/api/v1/github/link/authorize"); assign(result.authorize_url); }
    catch (e) { setErr(errorText(e)); }
  };
  return <section aria-label="GitHub account" className="space-y-4 text-sm">
    {err && <Alert tone="danger" role="alert">{err}</Alert>}
    {!link ? <SkeletonRows label="Loading GitHub link..." /> : link.linked ? <div className="space-y-2"><Badge tone="success">GitHub linked</Badge><p className="font-mono">GitHub: {link.login} (id {link.github_user_id})</p></div> : <>
      <p className="text-muted-foreground">Link your GitHub account first</p><Button onClick={() => void start()}>Link GitHub account</Button>
    </>}
  </section>;
}

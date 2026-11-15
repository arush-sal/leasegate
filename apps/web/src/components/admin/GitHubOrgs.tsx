import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";

function Approval({ scope, csrf, onDone }: { scope: Schemas["ProviderScope"]; csrf: string; onDone: () => Promise<void> }) {
  const [permissions, setPermissions] = useState<Schemas["GitHubPermission"][]>([]);
  const [outside, setOutside] = useState(false);
  const [temp, setTemp] = useState(false);
  const [f, setF] = useState({ protect_tag_key: "", protect_tag_value: "", reason: "" });
  const [err, setErr] = useState("");
  const approve = async () => {
    setErr("");
    try {
      await api("POST", "/api/v1/admin/scopes", { csrf, body: {
        provider: "github", scope_key: scope.scope_key, installation_id: scope.external_id,
        github: { allowed_permissions: permissions, allow_outside_collaborators: outside, allow_temp_teams: temp }, ...f,
      } satisfies Schemas["RegisterScope"] });
      await onDone();
    } catch (e) { setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "approve failed"); }
  };
  return <div className="space-y-2">
    <p>Installation ID: {scope.external_id}</p>
    <fieldset><legend>Allowed permissions</legend>{(["read", "triage", "write", "maintain"] as const).map((p) => <label key={p} className="flex gap-2">
      <input type="checkbox" checked={permissions.includes(p)} onChange={(e) => setPermissions(e.target.checked ? [...permissions, p] : permissions.filter((x) => x !== p))} />{p}
    </label>)}</fieldset>
    <label className="flex gap-2"><input type="checkbox" checked={outside} onChange={(e) => setOutside(e.target.checked)} />Allow outside collaborators</label>
    <label className="flex gap-2"><input type="checkbox" checked={temp} onChange={(e) => setTemp(e.target.checked)} />Allow temporary teams</label>
    {([ ["protect_tag_key", "Protect tag key"], ["protect_tag_value", "Protect tag value"], ["reason", "Reason"] ] as const).map(([k, label]) => <label key={k} className="block">{label}<input className="ml-2 border px-1" value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} /></label>)}
    {err && <p role="alert">{err}</p>}
    <Button disabled={!scope.external_id || !permissions.length || !f.protect_tag_key.trim() || !f.reason.trim()} onClick={() => void approve()}>Approve org</Button>
  </div>;
}

export function GitHubOrgs({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["ProviderScope"][] | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Schemas["ScopePage"]>("GET", "/api/v1/admin/scopes")
    .then((p) => setItems(p.items.filter((s) => s.provider === "github")))
    .catch((e: unknown) => setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "load failed")), []);
  useEffect(() => void load(), [load]);
  return <section aria-label="GitHub orgs" className="space-y-2 text-sm">
    <h3 className="font-medium">GitHub orgs</h3>
    <p>Orgs/teams are protected from Terraform only by admin selection; repos by tag/topic</p>
    {err && <p role="alert">{err}</p>}
    {!items && !err && <p>Loading...</p>}
    <ul className="divide-y rounded-lg border">{items?.map((s) => <li key={s.id} className="space-y-2 p-3">
      <p><span className="font-mono">{s.scope_key}</span> {s.status}</p>
      {s.status === "pending" && <Approval scope={s} csrf={csrf} onDone={load} />}
      {s.status === "approved" && s.github && <>
        <p>Allowed permissions: {s.github.allowed_permissions.join(", ")}</p>
        <p>Outside collaborators: {String(s.github.allow_outside_collaborators)}; temporary teams: {String(s.github.allow_temp_teams)}</p>
        {Object.entries(s.github.repo_permissions ?? {}).map(([id, ps]) => <p key={id}>Repo {id}: {ps.join(", ")}</p>)}
        <p>Protect tag {s.protect_tag_key}={s.protect_tag_value}</p>
      </>}
    </li>)}</ul>
  </section>;
}

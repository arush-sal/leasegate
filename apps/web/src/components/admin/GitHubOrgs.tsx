import { Checkbox } from "../ui/checkbox";
import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Badge } from "../ui/badge";
import { Field } from "../ui/label";
import { Input } from "../ui/input";
import { EmptyState } from "../ui/empty-state";
import { SkeletonRows } from "../ui/skeleton";
import { toast } from "../ui/toast";
import { useCallback, useEffect, useState } from "react";
import { api, type Schemas } from "@/api/client";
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
      toast({ title: "Organization approved", tone: "success" });
      await onDone();
    } catch (e) { setErr(errorText(e)); }
  };
  return <div className="space-y-4">
    <p>Installation ID: {scope.external_id}</p>
    <fieldset><legend>Allowed permissions</legend>{(["read", "triage", "write", "maintain"] as const).map((p) => <label key={p} className="flex items-center gap-2 text-sm">
      <Checkbox checked={permissions.includes(p)} onChange={(e) => setPermissions(e.target.checked ? [...permissions, p] : permissions.filter((x) => x !== p))} />{p}
    </label>)}</fieldset>
    <label className="flex items-center gap-2 text-sm"><Checkbox checked={outside} onChange={(e) => setOutside(e.target.checked)} />Allow outside collaborators</label>
    <label className="flex items-center gap-2 text-sm"><Checkbox checked={temp} onChange={(e) => setTemp(e.target.checked)} />Allow temporary teams</label>
    {([ ["protect_tag_key", "Protect tag key"], ["protect_tag_value", "Protect tag value"], ["reason", "Reason"] ] as const).map(([k, label]) => <Field key={k} label={label}>{ids => <Input {...ids} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />}</Field>)}
    {err && <Alert tone="danger" role="alert">{err}</Alert>}
    <Button disabled={!scope.external_id || !permissions.length || !f.protect_tag_key.trim() || !f.reason.trim()} onClick={() => void approve()}>Approve org</Button>
  </div>;
}

export function GitHubOrgs({ csrf }: { csrf: string }) {
  const [items, setItems] = useState<Schemas["ProviderScope"][] | null>(null);
  const [err, setErr] = useState("");
  const load = useCallback(() => api<Schemas["ScopePage"]>("GET", "/api/v1/admin/scopes")
    .then((p) => setItems(p.items.filter((s) => s.provider === "github")))
    .catch((e: unknown) => setErr(errorText(e))), []);
  useEffect(() => void load(), [load]);
  return <section aria-label="GitHub orgs" className="space-y-4 text-sm">
        <p>Orgs/teams are protected from Terraform only by admin selection; repos by tag/topic</p>
    {err && <Alert tone="danger" role="alert">{err}</Alert>}
    {!items && !err && <div role="status"><SkeletonRows label="Loading GitHub organizations..." /></div>}
    {items?.length === 0 && <EmptyState title="No GitHub organizations." />}
      <ul className="divide-y divide-border rounded-lg border border-border">{items?.map((s) => <li key={s.id} className="space-y-2 p-3">
      <p><span className="break-all font-mono">{s.scope_key}</span> <Badge term={`scope.${s.status}`} tone={s.status === "approved" ? "success" : "pending"}>{s.status}</Badge></p>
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

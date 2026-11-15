import { useEffect, useState } from "react";
import { api, ApiError, type Schemas } from "@/api/client";
import { Button } from "@/components/ui/button";
import { collaborator, teamMember, tempTeamMember } from "./keys";

export function GitHubRequestForm({ csrf, onDone }: { csrf: string; onDone: (requestId: string) => void }) {
  const [orgs, setOrgs] = useState<Schemas["GitHubOrg"][] | null>(null);
  const [key, setKey] = useState("");
  const [mode, setMode] = useState<"direct" | "team" | "temp">("direct");
  const [repoKey, setRepoKey] = useState("");
  const [teamKey, setTeamKey] = useState("");
  const [repos, setRepos] = useState<string[]>([]);
  const [permission, setPermission] = useState<Schemas["GitHubPermission"] | "">("");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    api<Schemas["GitHubOrgPage"]>("GET", "/api/v1/github/orgs").then((p) => live && setOrgs(p.items))
      .catch((e: unknown) => live && setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "load failed"));
    return () => { live = false; };
  }, []);
  if (!orgs) return err ? <p role="alert">{err}</p> : <p>Loading...</p>;
  const org = orgs.find((o) => o.org_key === key);
  const repo = org?.repos.find((r) => r.repo_key === repoKey);
  const team = org?.teams.find((t) => t.team_key === teamKey && !t.idp_synced);
  const membership = mode === "direct" ? org?.org_member === true || (org?.org_member === false && org.config.allow_outside_collaborators) : org?.org_member === true;
  const ready = org?.github_user_id != null && membership && reason.trim() && (mode === "team"
    ? !!team && repos.length > 0 && repos.length <= 25
    : !!repo && !!permission && repo.allowed_permissions.includes(permission) && (mode !== "temp" || org.config.allow_temp_teams));
  const submit = async () => {
    if (!ready || !org || org.github_user_id === null) return;
    const edge = mode === "team" ? teamMember(team!, org.github_user_id, repos)
      : mode === "temp" ? tempTeamMember(repo!, org.github_user_id, permission as Schemas["GitHubPermission"])
      : collaborator(repo!, org.github_user_id, permission as Schemas["GitHubPermission"]);
    setErr("");
    try {
      const a = await api<Schemas["Accepted"]>("POST", "/api/v1/requests", { csrf, body: { provider: "github", ...edge, reason } satisfies Schemas["CreateRequest"] });
      onDone(a.request_id ?? "");
    } catch (e) { setErr(e instanceof ApiError ? `${e.code}: ${e.message}` : "submit failed"); }
  };
  return (
    <section aria-label="New GitHub request" className="mt-4 space-y-3 text-sm">
      {orgs.length === 0 && <p>No GitHub orgs are registered.</p>}
      <label className="block">Organization<select className="ml-2 border" value={key} onChange={(e) => { setKey(e.target.value); setMode("direct"); setRepoKey(""); setTeamKey(""); setRepos([]); setPermission(""); }}>
        <option value="">Select...</option>{orgs.map((o) => <option key={o.org_key} value={o.org_key}>{o.login}</option>)}
      </select></label>
      {org && <>
        {org.github_user_id === null && <p>Link your GitHub account first</p>}
        <fieldset className="space-y-1"><legend>Mode</legend>
          <label className="flex gap-2"><input type="radio" name="github-mode" checked={mode === "direct"} onChange={() => setMode("direct")} />Direct collaborator</label>
          <label className="flex gap-2"><input type="radio" name="github-mode" checked={mode === "team"} onChange={() => setMode("team")} />Existing team</label>
          {org.config.allow_temp_teams && <label className="flex gap-2"><input type="radio" name="github-mode" checked={mode === "temp"} onChange={() => setMode("temp")} />Temporary team</label>}
        </fieldset>
        {org.org_member === false && (mode === "direct" ? <p>You are not an org member: an invitation will be sent that you must accept; LeaseGate never invites you to the org.</p> : <p>Org membership required; LeaseGate never sends org invitations</p>)}
        {org.org_member === false && mode === "direct" && !org.config.allow_outside_collaborators && <p>Outside collaborators are disabled for this org.</p>}
        {mode === "team" ? <>
          <label className="block">Team<select className="ml-2 border" value={teamKey} onChange={(e) => { setTeamKey(e.target.value); setRepos([]); }}>
            <option value="">Select...</option>{org.teams.map((t) => <option key={t.team_key} value={t.team_key} disabled={t.idp_synced}>{t.slug}{t.idp_synced && " - IdP-synced, never modified"}</option>)}
          </select></label>
          {team && <>
            <p>Team access (including inherited repos):</p>
            <ul>{team.computed_repos.map((r) => <li key={r.repo_key}>{r.full_name} ({r.permission})</li>)}</ul>
            <fieldset><legend>Requested repos (1 to 25)</legend>{org.repos.map((r) => <label key={r.repo_key} className="flex gap-2">
              <input type="checkbox" checked={repos.includes(r.repo_key)} disabled={repos.length >= 25 && !repos.includes(r.repo_key)} onChange={(e) => setRepos(e.target.checked ? [...repos, r.repo_key] : repos.filter((k) => k !== r.repo_key))} />{r.full_name}
            </label>)}</fieldset>
          </>}
        </> : <>
          <label className="block">Repository<select className="ml-2 border" value={repoKey} onChange={(e) => { setRepoKey(e.target.value); setPermission(""); }}>
            <option value="">Select...</option>{org.repos.map((r) => <option key={r.repo_key} value={r.repo_key}>{r.full_name}</option>)}
          </select></label>
          {repo && <label className="block">Permission<select className="ml-2 border" value={permission} onChange={(e) => setPermission(e.target.value as Schemas["GitHubPermission"])}>
            <option value="">Select...</option>{repo.allowed_permissions.map((p) => <option key={p} value={p}>{p}</option>)}
          </select></label>}
        </>}
      </>}
      <label className="block">Reason<input className="ml-2 w-80 border px-1" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
      {err && <p role="alert">{err}</p>}
      <Button disabled={!ready} onClick={() => void submit()}>Submit request</Button>
    </section>
  );
}

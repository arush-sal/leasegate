import { useMe, useRoles } from "@/app/session";
import { EmergencyGrant } from "@/components/admin/EmergencyGrant";
import { DriftEvents } from "@/components/admin/DriftEvents";
import { EksClusters } from "@/components/admin/EksClusters";
import { GitHubOrgs } from "@/components/admin/GitHubOrgs";
import { Identities } from "@/components/admin/Identities";
import { IdentityMappings } from "@/components/admin/IdentityMappings";
import { ResourceSelection } from "@/components/admin/ResourceSelection";
import { Scopes } from "@/components/admin/Scopes";
import { Config } from "@/components/admin/Config";
import { ProtectedResources } from "@/components/admin/ProtectedResources";
import { Routes, Route, NavLink, Navigate } from "react-router";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";

export function AdminPage() {
  const me = useMe();
  const { admin } = useRoles();
  const csrf = me.csrf_token;
  const sections = [
    { path: '', title: 'Protected resources', description: 'Protection evidence and resource selection decisions.', content: <ProtectedResources /> },
    ...(admin ? [
      { path: 'emergency', title: 'Emergency grants', description: 'Issue time-limited emergency access for a beneficiary.', content: <EmergencyGrant csrf={csrf} /> },
      { path: 'config', title: 'Config', description: 'Read-only runtime configuration and delivery channels.', content: <Config /> },
      { path: 'scopes', title: 'Scopes', description: 'Register AWS accounts and their protection tags.', content: <Scopes csrf={csrf} /> },
      { path: 'eks', title: 'EKS clusters', description: 'Manage cluster registration and access allowlists.', content: <EksClusters csrf={csrf} /> },
      { path: 'github', title: 'GitHub orgs', description: 'Approve discovered organizations and allowed permissions.', content: <GitHubOrgs csrf={csrf} /> },
      { path: 'drift', title: 'Drift events', description: 'Review observed provider access changes.', content: <DriftEvents csrf={csrf} /> },
      { path: 'selection', title: 'Resource selection', description: 'Choose which discovered resources LeaseGate may manage.', content: <ResourceSelection csrf={csrf} /> },
      { path: 'identities', title: 'Identities', description: 'Disable an identity and end all its access, or re-enable it.', content: <Identities csrf={csrf} selfId={me.identity_id} /> },
      { path: 'mappings', title: 'Identity mappings', description: 'Map identities to discovered IAM users.', content: <IdentityMappings csrf={csrf} /> },
    ] : []),
  ];
  return <>
    <PageHeader title="Admin" description={admin ? 'Providers, resources, scopes and identity mappings.' : 'Read-only view for auditors.'} />
    <nav aria-label="Admin sections" className="min-w-0 overflow-x-auto border-b border-border pb-2">
      <div className="flex w-max gap-1">{sections.map(section => <NavLink key={section.path} end to={`/admin${section.path ? '/' + section.path : ''}`} className={({ isActive }) => `whitespace-nowrap rounded-md px-3 py-2 text-sm font-medium transition-colors ${isActive ? 'bg-accent text-accent-foreground' : 'text-muted-foreground hover:bg-muted hover:text-foreground'}`}>{section.title}</NavLink>)}</div>
    </nav>
    <Routes>{sections.map(section => <Route key={section.path} path={section.path || '/'} element={<Card className="min-w-0 space-y-5 p-5 sm:p-6"><div className="space-y-1"><h2 className="text-base font-semibold">{section.title}</h2><p className="text-sm text-muted-foreground">{section.description}</p></div>{section.content}</Card>} />)}<Route path="*" element={<Navigate replace to="/admin" />} /></Routes>
  </>;
}

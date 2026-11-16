// TODO(cp2 group D): owns this file. Admin (/admin/*: tabs split out of portal/Portal.tsx and components/admin/*).
// Temporary cp2-foundation wrapper: the pre-cp2 stack on one page.
import { useMe, useRoles } from "@/app/session";
import { DriftEvents } from "@/components/admin/DriftEvents";
import { EksClusters } from "@/components/admin/EksClusters";
import { GitHubOrgs } from "@/components/admin/GitHubOrgs";
import { IdentityMappings } from "@/components/admin/IdentityMappings";
import { ResourceSelection } from "@/components/admin/ResourceSelection";
import { Scopes } from "@/components/admin/Scopes";
import { Config, ProtectedResources } from "@/components/portal/Portal";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";

export function AdminPage() {
  const me = useMe();
  const { admin } = useRoles();
  const csrf = me.csrf_token;
  return (
    <>
      <PageHeader title="Admin" description={admin ? "Providers, resources, scopes and identity mappings." : "Read-only view for auditors."} />
      {[<ProtectedResources key="p" />, ...(admin ? [<Config key="c" />, <Scopes key="s" csrf={csrf} />, <EksClusters key="e" csrf={csrf} />, <GitHubOrgs key="g" csrf={csrf} />, <DriftEvents key="d" csrf={csrf} />, <ResourceSelection key="r" csrf={csrf} />, <IdentityMappings key="i" csrf={csrf} />] : [])].map((section) => (
        <Card key={section.key} className="p-5 sm:p-6">{section}</Card>
      ))}
    </>
  );
}

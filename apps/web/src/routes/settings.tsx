import { useMe } from "@/app/session";
import { SlackLink } from "@/components/settings/SlackLink";
import { GitHubLink } from "@/components/github/GitHubLink";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { ThemeToggle } from "@/components/ui/theme-toggle";

export function SettingsPage() {
  const me = useMe();
  return (
    <>
      <PageHeader title="Settings" />
      <Card>
        <CardHeader>
          <h2 className="text-base font-semibold">Appearance</h2>
          <CardDescription>Light, dark, or follow your system setting. Stored in this browser only.</CardDescription>
        </CardHeader>
        <CardContent><ThemeToggle /></CardContent>
      </Card>
      {me.linkable?.slack && <Card><CardHeader><h2 className="text-base font-semibold">Slack account</h2><CardDescription>Link Slack to receive access updates.</CardDescription></CardHeader><CardContent><SlackLink /></CardContent></Card>}
      {me.linkable?.github && <Card><CardHeader><h2 className="text-base font-semibold">GitHub account</h2><CardDescription>Connect your GitHub identity for access requests.</CardDescription></CardHeader><CardContent><GitHubLink csrf={me.csrf_token} /></CardContent></Card>}
    </>
  );
}

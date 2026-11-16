// TODO(cp2 group D): owns this file. Settings (/settings: Slack and GitHub linking, appearance). Temporary wrapper.
import { useMe } from "@/app/session";
import { Settings } from "@/components/portal/Portal";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { ThemeToggle } from "@/components/ui/theme-toggle";

export function SettingsPage() {
  const me = useMe();
  return (
    <>
      <PageHeader title="Settings" />
      <Card>
        <CardHeader>
          <CardTitle>Appearance</CardTitle>
          <CardDescription>Light, dark, or follow your system setting. Stored in this browser only.</CardDescription>
        </CardHeader>
        <CardContent><ThemeToggle /></CardContent>
      </Card>
      <Card className="p-5 sm:p-6"><Settings csrf={me.csrf_token} /></Card>
    </>
  );
}

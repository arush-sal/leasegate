import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";

type VersionInfo = { version: string; commit: string; ui: string };

export default function App() {
  const [info, setInfo] = useState<VersionInfo | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Same-origin relative URL; no backend address, credentials or tokens in the bundle.
  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/v1/version", { headers: { Accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setInfo((await res.json()) as VersionInfo);
      setError(null);
    } catch (e) {
      setInfo(null);
      setError(e instanceof Error ? e.message : "request failed");
    }
  }, []);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial fetch on mount
    void load();
  }, [load]);

  return (
    <main className="mx-auto max-w-md p-8 font-sans">
      <h1 className="text-2xl font-semibold">LeaseGate</h1>
      <p className="text-neutral-600">Time-bound access. Verified control.</p>
      <section className="mt-6 rounded-lg border border-neutral-200 p-4" aria-live="polite">
        {error && <p role="alert">Backend unreachable: {error}</p>}
        {info && (
          <dl>
            <dt className="font-medium">Version</dt>
            <dd>{info.version}</dd>
            <dt className="font-medium">Commit</dt>
            <dd>{info.commit}</dd>
            <dt className="font-medium">UI mode</dt>
            <dd>{info.ui}</dd>
          </dl>
        )}
        {!info && !error && <p>Loading...</p>}
        <Button className="mt-4" variant="outline" onClick={() => void load()}>
          Refresh
        </Button>
      </section>
    </main>
  );
}

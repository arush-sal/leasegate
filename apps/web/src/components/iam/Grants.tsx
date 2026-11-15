import { useEffect, useState } from "react";
import { api, type Schemas } from "@/api/client";
import { statusLabel } from "@/lib/status";
import { ResidualNote } from "./ResidualNote";

export function Grants() {
  const [items, setItems] = useState<Schemas["Grant"][] | null>(null);
  const [err, setErr] = useState(false);
  useEffect(() => {
    api<Schemas["GrantPage"]>("GET", "/api/v1/grants").then((p) => setItems(p.items)).catch(() => setErr(true));
  }, []);
  if (err) return <p role="alert">Could not load grants.</p>;
  if (!items) return <p>Loading grants...</p>;
  return (
    <ul className="mt-2 divide-y rounded-lg border">
      {items.map((g) => (
        <li key={g.id} className="p-3 text-sm">
          <span className="font-mono">{g.edge_key}</span> <span>{g.state === "INVITED" ? `Invitation pending${g.invitation_deadline ? ` until ${g.invitation_deadline}` : ""}; not active` : statusLabel(g.state)}</span>
          {g.residual_exposure && <ResidualNote r={g.residual_exposure} />}
        </li>
      ))}
    </ul>
  );
}

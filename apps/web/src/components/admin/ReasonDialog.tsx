import { useState, type ReactNode } from "react";
import { errorText } from "@/lib/errors";
import { Alert } from "../ui/alert";
import { Button } from "../ui/button";
import { Dialog } from "../ui/dialog";
import { Field } from "../ui/label";
import { Textarea } from "../ui/textarea";

type Props = {
  confirmLabel: string;
  ready?: boolean;
  onConfirm: (reason: string) => Promise<void>;
  onClose: () => void;
  children?: ReactNode;
};

// Mounted only while the dialog is open, so the reason and error reset on every open.
function ReasonForm({ confirmLabel, ready = true, onConfirm, onClose, children }: Props) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const blocked = busy || !ready || !reason.trim();
  const submit = async () => {
    if (blocked) return;
    setBusy(true); setErr("");
    try {
      await onConfirm(reason.trim());
      onClose();
    } catch (e) { setErr(errorText(e)); } finally { setBusy(false); }
  };
  return (
    <form className="space-y-3 text-sm" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
      {children}
      <Field label="Reason">{(ids) => <Textarea {...ids} required maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
      {err && <Alert tone="danger" role="alert">{err}</Alert>}
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" onClick={onClose}>Cancel</Button>
        <Button disabled={blocked}>{confirmLabel}</Button>
      </div>
    </form>
  );
}

// Confirmation dialog for admin actions that need a recorded reason.
export function ReasonDialog({ open, title, description, ...form }: Props & { open: boolean; title: string; description?: ReactNode }) {
  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) form.onClose(); }} title={title} description={description}>
      <ReasonForm {...form} />
    </Dialog>
  );
}

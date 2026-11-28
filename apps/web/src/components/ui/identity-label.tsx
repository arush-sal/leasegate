import { CopyId } from './copy-id';

export function IdentityLabel({ id, email, label }: { id?: string; email?: string; label: string }) {
  return email ? <span title={id}>{email}</span> : id ? <CopyId value={id} short label={`${label} ID`} /> : <>-</>;
}

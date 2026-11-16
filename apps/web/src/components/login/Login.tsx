import type { Meta } from '@/api/client';
import { loginError } from '@/lib/login-error';

export function Login({ meta }: { meta: Meta | null }) {
  const error = loginError(new URLSearchParams(window.location.search).get('error'));
  return <section aria-label="Sign in" className="max-w-xl space-y-4 rounded-lg border border-neutral-200 p-6">
    <h2>Sign in to LeaseGate</h2>
    <p>Use your organization's single sign-on to request and review access.</p>
    {error && <p role="alert">{error}</p>}
    <a className="inline-block rounded border border-neutral-400 px-4 py-2 underline" href="/auth/login">Sign in with SSO</a>
    {meta?.env === 'dev' && <aside aria-label="Development accounts" className="space-y-2 rounded border border-neutral-200 bg-neutral-50 p-4">
      <h3 className="font-semibold">Development accounts</h3>
      <p>alice@example.com: admin, approver</p>
      <p>bob@example.com: requester</p>
      <p>carol@example.com: auditor</p>
      <p>Password for all accounts: <code>password</code></p>
    </aside>}
  </section>;
}

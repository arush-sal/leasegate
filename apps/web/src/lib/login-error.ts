const messages = new Map([
  ['login_expired', 'Your sign-in attempt expired or was already used. Please sign in again.'],
  ['login_failed', 'Sign-in failed. Please try again.'],
  ['not_permitted', 'Your account is not permitted to sign in. Contact an administrator.'],
  ['unavailable', 'Sign-in is temporarily unavailable. Please try again later.'],
]);
export const loginError = (code: string | null): string | null => messages.get(code ?? '') ?? null;

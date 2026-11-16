import { expect, it } from 'vitest';
import { loginError } from './login-error';

it.each(['login_expired', 'login_failed', 'not_permitted', 'unavailable'])('maps %s to a friendly message', code => {
  expect(loginError(code)).toBeTruthy();
  expect(loginError(code)).not.toBe(code);
});
it.each([null, '', 'unknown', '<img onerror>', '__proto__', 'constructor'])('never echoes unknown input %s', code => {
  expect(loginError(code)).toBeNull();
});

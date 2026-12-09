import { OAuthStorage } from 'angular-oauth2-oidc';

/**
 * Split storage for the OAuth library (T116, FR-004, ADR-0010).
 *
 * Tokens and everything derived from them live ONLY in memory, so a reload loses them and a full-page authorization request
 * (PKCE, no refresh token) brings them back. Only the values that must survive the redirect to the Authorization Server and
 * back go to sessionStorage: the transient nonce (which carries the state), the PKCE verifier, and the route to return to.
 * Which keys are persisted is an explicit allow-list: a key the library adds in the future stays in memory by default.
 */
export const TRANSIENT_KEYS: ReadonlySet<string> = new Set(['nonce', 'PKCE_verifier', 'requested_route', 'session_state']);

export class SplitStorage implements OAuthStorage {
  private readonly memory = new Map<string, string>();

  constructor(private readonly session: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> = sessionStorage) {}

  getItem(key: string): string | null {
    return TRANSIENT_KEYS.has(key) ? this.session.getItem(key) : (this.memory.get(key) ?? null);
  }

  setItem(key: string, data: string): void {
    if (TRANSIENT_KEYS.has(key)) this.session.setItem(key, data);
    else this.memory.set(key, data);
  }

  removeItem(key: string): void {
    if (TRANSIENT_KEYS.has(key)) this.session.removeItem(key);
    else this.memory.delete(key);
  }

  /** for tests: what is held in memory */
  memoryKeys(): string[] {
    return [...this.memory.keys()];
  }
}

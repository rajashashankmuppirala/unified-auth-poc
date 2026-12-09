import { SplitStorage, TRANSIENT_KEYS } from './split-storage';

function fakeSession() {
  const data = new Map<string, string>();
  return { data, getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v), removeItem: (k: string) => void data.delete(k) };
}

describe('SplitStorage', () => {
  it('keeps every token and derived value in memory and out of session storage', () => {
    const session = fakeSession();
    const s = new SplitStorage(session);
    for (const key of ['access_token', 'id_token', 'refresh_token', 'expires_at', 'id_token_claims_obj', 'granted_scopes', 'access_token_stored_at', 'id_token_expires_at', 'id_token_stored_at', 'some_future_key']) {
      s.setItem(key, 'value-' + key);
      expect(s.getItem(key)).toBe('value-' + key);
    }
    expect(session.data.size).toBe(0);
    expect(s.memoryKeys()).toContain('access_token');
  });

  it('routes only the transient redirect values to session storage', () => {
    const session = fakeSession();
    const s = new SplitStorage(session);
    for (const key of TRANSIENT_KEYS) { s.setItem(key, 'v-' + key); expect(session.data.get(key)).toBe('v-' + key); expect(s.memoryKeys()).not.toContain(key); }
    expect([...session.data.keys()].sort()).toEqual([...TRANSIENT_KEYS].sort());
  });

  it('allows exactly nonce, PKCE verifier, requested route and session state across the redirect', () => {
    expect([...TRANSIENT_KEYS].sort()).toEqual(['PKCE_verifier', 'nonce', 'requested_route', 'session_state']);
  });

  it('removes from the right place and returns null for unknown keys', () => {
    const session = fakeSession();
    const s = new SplitStorage(session);
    s.setItem('nonce', 'n'); s.setItem('access_token', 'a');
    s.removeItem('nonce'); s.removeItem('access_token');
    expect(session.data.size).toBe(0);
    expect(s.getItem('access_token')).toBeNull();
    expect(s.getItem('never-set')).toBeNull();
  });

  it('a new instance (a reload) has no tokens, only what session storage kept', () => {
    const session = fakeSession();
    const first = new SplitStorage(session);
    first.setItem('access_token', 'secret'); first.setItem('PKCE_verifier', 'verifier');
    const afterReload = new SplitStorage(session);
    expect(afterReload.getItem('access_token')).toBeNull();
    expect(afterReload.getItem('PKCE_verifier')).toBe('verifier');
  });
});

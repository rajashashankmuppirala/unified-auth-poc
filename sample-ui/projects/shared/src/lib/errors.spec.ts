import { HttpErrorResponse } from '@angular/common/http';
import { describeError } from './errors';

describe('describeError', () => {
  it('gives plain, safe text for each status', () => {
    for (const status of [0, 400, 401, 403, 404, 409, 502, 503, 504, 500]) {
      const f = describeError(new HttpErrorResponse({ status, error: {} }));
      expect(f.title.length).toBeGreaterThan(0);
      expect(f.message).not.toMatch(/eyJ|Bearer|token/i);
    }
    expect(describeError(new HttpErrorResponse({ status: 403 })).title).toBe('Not permitted');
    expect(describeError(new HttpErrorResponse({ status: 404 })).message).toContain('not visible');
  });

  it('shows the service-provided detail for validation problems but never a raw body', () => {
    expect(describeError(new HttpErrorResponse({ status: 400, error: { detail: 'name must be 1 to 120 characters.' } })).message).toBe('name must be 1 to 120 characters.');
    expect(describeError(new HttpErrorResponse({ status: 500, error: { detail: 'stack trace here' } })).message).not.toContain('stack trace');
  });

  it('handles non-HTTP errors', () => {
    expect(describeError(new Error('boom')).message).not.toContain('boom');
  });
});

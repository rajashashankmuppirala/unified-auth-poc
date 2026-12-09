import { HttpErrorResponse } from '@angular/common/http';

export interface FriendlyError {
  title: string;
  message: string;
}

/** User-friendly text for an API failure. Never includes a token, a header value, or a raw response body. */
export function describeError(error: unknown): FriendlyError {
  if (!(error instanceof HttpErrorResponse)) return { title: 'Something went wrong', message: 'The request could not be completed. Try again.' };
  const detail = typeof error.error === 'object' && error.error && typeof (error.error as { detail?: unknown }).detail === 'string' ? ((error.error as { detail: string }).detail) : '';
  switch (error.status) {
    case 0: return { title: 'Cannot reach the service', message: 'The Gateway did not answer. Check your connection and try again.' };
    case 400: return { title: 'Check the form', message: detail || 'Some of the information is not valid.' };
    case 401: return { title: 'Your sign-in ended', message: 'You need to sign in again.' };
    case 403: return { title: 'Not permitted', message: 'You do not have permission to do this. Your role or the permissions of this sign-in do not allow it.' };
    case 404: return { title: 'Not found', message: 'This item does not exist or is not visible to you.' };
    case 409: return { title: 'Conflict', message: detail || 'This item changed in the meantime. Reload and try again.' };
    case 502:
    case 504: return { title: 'A service did not answer', message: 'A backend service is not responding. Try again shortly.' };
    case 503: return { title: 'Temporarily unavailable', message: 'Sign-in or authorization is temporarily unavailable. Try again shortly.' };
    default: return { title: 'Something went wrong', message: 'The request failed. Try again.' };
  }
}

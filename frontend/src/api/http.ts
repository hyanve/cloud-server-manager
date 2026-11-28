import type { ApiResponse } from '../types/api';

const TOKEN_STORAGE_KEY = 'csm_access_token';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

type AuthFailureHandler = (error: ApiError) => void;
let authFailureHandler: AuthFailureHandler | null = null;

export function setAuthFailureHandler(handler: AuthFailureHandler | null): void {
  authFailureHandler = handler;
}

export function getAccessToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setAccessToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type') && init.body && !(init.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json');
  }
  const token = getAccessToken();
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const response = await fetch(path, {
    ...init,
    headers,
  });

  const payload = (await response.json().catch(() => null)) as ApiResponse<T> | null;

  if (!response.ok || !payload || !payload.success) {
    const code = payload?.code ?? `HTTP_${response.status}`;
    const message = payload?.message ?? response.statusText ?? 'Request failed';
    const err = new ApiError(response.status, code, message);

    if (response.status === 401 && code === 'UNAUTHORIZED') {
      setAccessToken(null);
      authFailureHandler?.(err);
    } else if (response.status === 423 && code === 'VAULT_SEALED') {
      authFailureHandler?.(err);
    }
    throw err;
  }

  return payload.data;
}

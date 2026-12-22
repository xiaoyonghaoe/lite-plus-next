import { ApiErrorSchema, type ApiErrorPayload } from './schemas';

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly field?: string;
  public readonly suggestion?: string;
  public readonly allowedValues?: string[];

  constructor(status: number, payload: ApiErrorPayload) {
    super(payload.message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = payload.code;
    this.field = payload.field;
    this.suggestion = payload.suggestion;
    this.allowedValues = payload.allowed_values;
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

type UnauthorizedHandler = () => void;
let unauthorizedHandler: UnauthorizedHandler | null = null;

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null): void {
  unauthorizedHandler = fn;
}

function shouldNotifyUnauthorized(path: string, status: number, errorCode?: string): boolean {
  if (status !== 401) return false;
  if (
    path.startsWith('/api/v1/auth/login') ||
    path.startsWith('/api/v1/auth/passkey/login') ||
    path.startsWith('/api/v1/install/')
  ) {
    return false;
  }
  if (
    errorCode === 'AUTH_TOTP_INVALID' ||
    errorCode === 'AUTH_TOTP_REPLAYED' ||
    errorCode === 'AUTH_INVALID_CREDENTIALS' ||
    errorCode === 'AUTH_STEP_UP_REQUIRED'
  ) {
    return false;
  }
  return true;
}

export async function apiRequest<TResponse>(
  path: string,
  options: RequestOptions = {},
): Promise<TResponse> {
  const { method = 'GET', body, headers = {}, signal } = options;
  const reqHeaders: Record<string, string> = {
    Accept: 'application/json',
    ...headers,
  };
  let serializedBody: string | undefined;
  if (body !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
    serializedBody = JSON.stringify(body);
  }

  const response = await fetch(path, {
    method,
    credentials: 'include',
    headers: reqHeaders,
    body: serializedBody,
    signal,
  });

  const text = await response.text();
  let parsed: unknown = undefined;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      parsed = undefined;
    }
  }

  if (!response.ok) {
    const validated = ApiErrorSchema.safeParse(parsed);
    const errCode = validated.success ? validated.data.code : undefined;
    if (shouldNotifyUnauthorized(path, response.status, errCode)) {
      unauthorizedHandler?.();
    }
    if (validated.success) {
      throw new ApiClientError(response.status, validated.data);
    }
    throw new ApiClientError(response.status, {
      code: 'HTTP_ERROR',
      message: text || `Request failed with status ${response.status}`,
    });
  }

  return parsed as TResponse;
}

export async function apiRequestText(
  path: string,
  options: RequestOptions = {},
): Promise<string> {
  const { method = 'GET', body, headers = {}, signal } = options;
  const reqHeaders: Record<string, string> = {
    Accept: 'text/plain, application/json',
    ...headers,
  };
  let serializedBody: string | undefined;
  if (body !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
    serializedBody = JSON.stringify(body);
  }

  const response = await fetch(path, {
    method,
    credentials: 'include',
    headers: reqHeaders,
    body: serializedBody,
    signal,
  });

  const text = await response.text();
  if (!response.ok) {
    let parsed: unknown = undefined;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      parsed = undefined;
    }
    const validated = ApiErrorSchema.safeParse(parsed);
    const errCode = validated.success ? validated.data.code : undefined;
    if (shouldNotifyUnauthorized(path, response.status, errCode)) {
      unauthorizedHandler?.();
    }
    if (validated.success) {
      throw new ApiClientError(response.status, validated.data);
    }
    throw new ApiClientError(response.status, {
      code: 'HTTP_ERROR',
      message: text || `Request failed with status ${response.status}`,
    });
  }
  return text;
}

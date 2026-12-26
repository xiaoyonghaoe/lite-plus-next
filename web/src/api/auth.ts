import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiRequest } from './client';
import type { components } from './generated/schema';

export type HealthResponse = components['schemas']['HealthResponse'] & {
  commit?: string;
};
export type InstallStatusResponse = components['schemas']['InstallStatusResponse'];
export type InstallSetupRequest = components['schemas']['InstallSetupRequest'];
export type InstallSetupResponse = components['schemas']['InstallSetupResponse'];
export type LoginRequest = components['schemas']['LoginRequest'];
export type LoginTOTPRequest = components['schemas']['LoginTOTPRequest'];
export type LoginResult = components['schemas']['LoginResult'];
export type MeResponse = components['schemas']['MeResponse'];
export type OkResponse = components['schemas']['OkResponse'];
export type PasskeyChallengeResponse = components['schemas']['PasskeyChallengeResponse'];
export type PasskeySummary = components['schemas']['PasskeySummary'];

export const authKeys = {
  installStatus: ['install', 'status'] as const,
  health: ['health'] as const,
  me: ['auth', 'me'] as const,
};

/**
 * Cancels and removes all cached authenticated queries (including stale 401 errors
 * left over from an expired session) without disturbing public install/health/auth state.
 */
export function clearAuthenticatedQueryCache(qc: QueryClient): void {
  const isProtectedQuery = (query: { queryKey: readonly unknown[] }) => {
    const root = query.queryKey[0];
    return root !== 'install' && root !== 'health' && root !== 'auth';
  };
  void qc.cancelQueries({ predicate: isProtectedQuery });
  qc.removeQueries({ predicate: isProtectedQuery });
}

export function useInstallStatus() {
  return useQuery({
    queryKey: authKeys.installStatus,
    queryFn: () => apiRequest<InstallStatusResponse>('/api/v1/install/status'),
    retry: false,
  });
}

export function useHealth() {
  return useQuery({
    queryKey: authKeys.health,
    queryFn: () => apiRequest<HealthResponse>('/api/v1/health'),
    refetchInterval: 30_000,
    retry: false,
  });
}

export function useMe(enabled: boolean) {
  return useQuery({
    queryKey: authKeys.me,
    queryFn: () => apiRequest<MeResponse>('/api/v1/auth/me'),
    enabled,
    retry: false,
  });
}

export function useInstallSetupMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: InstallSetupRequest) =>
      apiRequest<InstallSetupResponse>('/api/v1/install/setup', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: async () => {
      clearAuthenticatedQueryCache(qc);
      await qc.invalidateQueries({ queryKey: authKeys.installStatus });
      await qc.invalidateQueries({ queryKey: authKeys.me });
    },
  });
}

export function useLoginMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: LoginRequest) =>
      apiRequest<LoginResult>('/api/v1/auth/login', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: async (res) => {
      if (!res.requires_totp) {
        clearAuthenticatedQueryCache(qc);
        await qc.invalidateQueries({ queryKey: authKeys.me });
      }
    },
  });
}

export function useLoginTotpMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: LoginTOTPRequest) =>
      apiRequest<LoginResult>('/api/v1/auth/login/totp', {
        method: 'POST',
        body: payload,
      }),
    onSuccess: async () => {
      clearAuthenticatedQueryCache(qc);
      await qc.invalidateQueries({ queryKey: authKeys.me });
    },
  });
}

export function useLogoutMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      apiRequest<OkResponse>('/api/v1/auth/logout', {
        method: 'POST',
      }),
    onSuccess: () => {
      clearAuthenticatedQueryCache(qc);
      qc.setQueryData(authKeys.me, null);
      void qc.invalidateQueries({ queryKey: authKeys.me });
    },
  });
}

export async function touchSession(): Promise<OkResponse> {
  return apiRequest<OkResponse>('/api/v1/auth/session/touch', {
    method: 'POST',
  });
}

export function useSetPasswordEnabledMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (enabled: boolean) =>
      apiRequest<{ ok: boolean; password_enabled: boolean }>('/api/v1/auth/password-login', {
        method: 'PUT',
        body: { enabled },
      }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: authKeys.me });
    },
  });
}

// Strict Base64URL <-> ArrayBuffer codecs for WebAuthn Passkey flows (zero `any`)
function base64UrlToUint8Array(base64Url: string): Uint8Array<ArrayBuffer> {
  const padded = base64Url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function arrayBufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i];
    if (byte !== undefined) {
      binary += String.fromCharCode(byte);
    }
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

interface RawAssertionOptions {
  publicKey: {
    challenge: string;
    rpId?: string;
    timeout?: number;
    userVerification?: UserVerificationRequirement;
    allowCredentials?: Array<{
      id: string;
      type: PublicKeyCredentialType;
      transports?: AuthenticatorTransport[];
    }>;
  };
}

function isRawAssertionOptions(value: unknown): value is RawAssertionOptions {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const maybe = value as { publicKey?: unknown };
  if (typeof maybe.publicKey !== 'object' || maybe.publicKey === null) {
    return false;
  }
  const pk = maybe.publicKey as { challenge?: unknown };
  return typeof pk.challenge === 'string';
}

export async function loginWithPasskey(): Promise<LoginResult> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('当前浏览器不支持 WebAuthn Passkey');
  }

  const begin = await apiRequest<PasskeyChallengeResponse>('/api/v1/auth/passkey/login/begin', {
    method: 'POST',
  });

  if (!isRawAssertionOptions(begin.options)) {
    throw new Error('服务端返回的 Passkey 挑战参数无效');
  }

  const pk = begin.options.publicKey;
  const publicKeyOptions: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(pk.challenge),
    rpId: pk.rpId,
    timeout: pk.timeout,
    userVerification: pk.userVerification,
    allowCredentials: pk.allowCredentials?.map((c) => ({
      id: base64UrlToUint8Array(c.id),
      type: c.type,
      transports: c.transports,
    })),
  };

  const credential = await navigator.credentials.get({ publicKey: publicKeyOptions });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error('未获取到 Passkey 凭据');
  }
  const response = credential.response;
  if (!(response instanceof AuthenticatorAssertionResponse)) {
    throw new Error('无效的 Passkey 响应类型');
  }

  const finishPayload = {
    id: credential.id,
    rawId: arrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      signature: arrayBufferToBase64Url(response.signature),
      userHandle: response.userHandle ? arrayBufferToBase64Url(response.userHandle) : null,
    },
  };

  return apiRequest<LoginResult>(
    `/api/v1/auth/passkey/login/finish?challenge_id=${encodeURIComponent(begin.challenge_id)}`,
    {
      method: 'POST',
      body: finishPayload,
    },
  );
}

interface RawCreationOptions {
  publicKey: {
    challenge: string;
    rp: PublicKeyCredentialRpEntity;
    user: {
      id: string;
      name: string;
      displayName: string;
    };
    pubKeyCredParams: PublicKeyCredentialParameters[];
    timeout?: number;
    excludeCredentials?: Array<{
      id: string;
      type: PublicKeyCredentialType;
      transports?: AuthenticatorTransport[];
    }>;
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    attestation?: AttestationConveyancePreference;
  };
}

function isRawCreationOptions(value: unknown): value is RawCreationOptions {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const maybe = value as { publicKey?: unknown };
  if (typeof maybe.publicKey !== 'object' || maybe.publicKey === null) {
    return false;
  }
  const pk = maybe.publicKey as { challenge?: unknown; user?: unknown; rp?: unknown };
  if (typeof pk.challenge !== 'string' || typeof pk.rp !== 'object' || pk.rp === null) {
    return false;
  }
  if (typeof pk.user !== 'object' || pk.user === null) {
    return false;
  }
  const user = pk.user as { id?: unknown; name?: unknown };
  return typeof user.id === 'string' && typeof user.name === 'string';
}

export async function registerPasskey(name: string): Promise<PasskeySummary> {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    throw new Error('当前浏览器不支持 WebAuthn Passkey');
  }

  const begin = await apiRequest<PasskeyChallengeResponse>('/api/v1/auth/passkeys/register/begin', {
    method: 'POST',
    body: { name: name.trim() || 'Passkey 设备' },
  });

  if (!isRawCreationOptions(begin.options)) {
    throw new Error('服务端返回的 Passkey 注册挑战参数无效');
  }

  const pk = begin.options.publicKey;
  const publicKeyOptions: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToUint8Array(pk.challenge),
    rp: pk.rp,
    user: {
      id: base64UrlToUint8Array(pk.user.id),
      name: pk.user.name,
      displayName: pk.user.displayName || pk.user.name,
    },
    pubKeyCredParams: pk.pubKeyCredParams,
    timeout: pk.timeout,
    excludeCredentials: pk.excludeCredentials?.map((c) => ({
      id: base64UrlToUint8Array(c.id),
      type: c.type,
      transports: c.transports,
    })),
    authenticatorSelection: pk.authenticatorSelection,
    attestation: pk.attestation,
  };

  const credential = await navigator.credentials.create({ publicKey: publicKeyOptions });
  if (!(credential instanceof PublicKeyCredential)) {
    throw new Error('未获取到 Passkey 注册凭据');
  }
  const response = credential.response;
  if (!(response instanceof AuthenticatorAttestationResponse)) {
    throw new Error('无效的 Passkey 注册响应类型');
  }

  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : undefined;

  const finishPayload = {
    id: credential.id,
    rawId: arrayBufferToBase64Url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: arrayBufferToBase64Url(response.attestationObject),
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      ...(transports ? { transports } : {}),
    },
  };

  return apiRequest<PasskeySummary>(
    `/api/v1/auth/passkeys/register/finish?challenge_id=${encodeURIComponent(begin.challenge_id)}`,
    {
      method: 'POST',
      body: finishPayload,
    },
  );
}

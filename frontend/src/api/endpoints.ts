import { request } from './http';
import type {
  AccountSyncSummary,
  AddRuleCommand,
  AuditLogPage,
  CloudAccount,
  CredentialTestResult,
  GenerateSshKeyPayload,
  GeoIpDbStatus,
  GeoIpInfo,
  LoginStep1Response,
  LoginSuccessResponse,
  PasskeyAuthenticationOptions,
  PasskeyItem,
  PasskeyRegistrationOptions,
  PowerAction,
  ProxyProfile,
  ProxySavePayload,
  ProxyTestDraftPayload,
  ProxyTestResult,
  RegionOption,
  RuleOperationResult,
  RulePreset,
  SaveAccountPayload,
  SaveSshCredentialPayload,
  SecurityGroupDetail,
  SecurityGroupSummary,
  SecurityOverview,
  ServerInstance,
  ServerSshConfigPayload,
  ServerSshTestPayload,
  SessionItem,
  SetupCompleteResponse,
  SetupInitResponse,
  SshCredential,
  SshTestResult,
  SshWsTicketRequest,
  SshWsTicketResponse,
  SystemStatus,
  TotpSetupInfo,
} from '../types/api';

export const api = {
  getSystemStatus: () => request<SystemStatus>('/api/v1/system/status'),

  setup: {
    initAdmin: (username: string, password: string) =>
      request<SetupInitResponse>('/api/v1/setup/init-admin', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      }),
    bindTotp: (setupToken: string, code: string) =>
      request<void>('/api/v1/setup/bind-totp', {
        method: 'POST',
        body: JSON.stringify({ setupToken, code }),
      }),
    getPasskeyOptions: (setupToken: string) =>
      request<PasskeyRegistrationOptions>('/api/v1/setup/passkey/register-options', {
        method: 'POST',
        body: JSON.stringify({ setupToken }),
      }),
    registerPasskey: (setupToken: string, label: string, credentialJson: string) =>
      request<{ id: string; label: string; createdAt: number }>('/api/v1/setup/passkey/register', {
        method: 'POST',
        body: JSON.stringify({ setupToken, label, credentialJson }),
      }),
    complete: (setupToken: string, deviceName: string) =>
      request<SetupCompleteResponse>('/api/v1/setup/complete', {
        method: 'POST',
        body: JSON.stringify({ setupToken, clientType: 'web', deviceName }),
      }),
  },

  auth: {
    loginStep1: (username: string, password: string) =>
      request<LoginStep1Response>('/api/v1/auth/login/step1', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      }),
    loginStep2Totp: (params: {
      preAuthToken: string;
      code?: string;
      recoveryCode?: string;
      deviceName: string;
    }) =>
      request<LoginSuccessResponse>('/api/v1/auth/login/step2/totp', {
        method: 'POST',
        body: JSON.stringify({ ...params, clientType: 'web' }),
      }),
    loginStep2Passkey: (params: {
      preAuthToken: string;
      credentialJson: string;
      deviceName: string;
    }) =>
      request<LoginSuccessResponse>('/api/v1/auth/login/step2/passkey', {
        method: 'POST',
        body: JSON.stringify({ ...params, clientType: 'web' }),
      }),
    lockVault: () =>
      request<void>('/api/v1/auth/vault/lock', {
        method: 'POST',
      }),
    logout: () =>
      request<void>('/api/v1/auth/logout', {
        method: 'POST',
      }),
  },

  security: {
    getOverview: () => request<SecurityOverview>('/api/v1/security/overview'),
    listPasskeys: () => request<PasskeyItem[]>('/api/v1/security/passkeys'),
    getPasskeyRegisterOptions: () =>
      request<PasskeyRegistrationOptions>('/api/v1/security/passkeys/register-options', {
        method: 'POST',
      }),
    registerPasskey: (label: string, credentialJson: string) =>
      request<PasskeyItem>('/api/v1/security/passkeys/register', {
        method: 'POST',
        body: JSON.stringify({ label, credentialJson }),
      }),
    renamePasskey: (id: string, label: string) =>
      request<PasskeyItem>(`/api/v1/security/passkeys/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ label }),
      }),
    deletePasskey: (id: string) =>
      request<void>(`/api/v1/security/passkeys/${id}`, {
        method: 'DELETE',
      }),
    getTotpSetupOptions: () =>
      request<TotpSetupInfo>('/api/v1/security/totp/setup-options', {
        method: 'POST',
      }),
    enableTotp: (currentPassword: string, code: string) =>
      request<void>('/api/v1/security/totp/enable', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, code }),
      }),
    disableTotp: (currentPassword: string) =>
      request<void>('/api/v1/security/totp/disable', {
        method: 'POST',
        body: JSON.stringify({ currentPassword }),
      }),
    regenerateRecoveryCodes: (currentPassword: string) =>
      request<{ recoveryCodes: string[] }>('/api/v1/security/recovery-codes/regenerate', {
        method: 'POST',
        body: JSON.stringify({ currentPassword }),
      }),
    getPasswordPasskeyOptions: () =>
      request<PasskeyAuthenticationOptions>('/api/v1/security/password/passkey-options', {
        method: 'POST',
      }),
    changePassword: (payload: {
      currentPassword: string;
      newPassword: string;
      totpCode?: string;
      passkeyCredentialJson?: string;
    }) =>
      request<void>('/api/v1/security/password', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    listSessions: () => request<SessionItem[]>('/api/v1/security/sessions'),
    revokeSession: (id: string) =>
      request<void>(`/api/v1/security/sessions/${id}`, {
        method: 'DELETE',
      }),
    batchRevokeSessions: (sessionIds: string[]) =>
      request<{ revokedCount: number }>('/api/v1/security/sessions/batch-revoke', {
        method: 'POST',
        body: JSON.stringify({ sessionIds }),
      }),
    revokeOtherSessions: () =>
      request<{ revokedCount: number }>('/api/v1/security/sessions/revoke-others', {
        method: 'POST',
      }),
  },

  audit: {
    listLogs: (
      page: number,
      size: number,
      filters?: {
        action?: string;
        targetType?: string;
        clientIp?: string;
        keyword?: string;
        startTime?: number;
        endTime?: number;
      },
    ) => {
      const params = new URLSearchParams({
        page: String(page),
        size: String(size),
      });
      if (filters?.action) {
        params.set('action', filters.action);
      }
      if (filters?.targetType) {
        params.set('targetType', filters.targetType);
      }
      if (filters?.clientIp) {
        params.set('clientIp', filters.clientIp);
      }
      if (filters?.keyword) {
        params.set('keyword', filters.keyword);
      }
      if (filters?.startTime !== undefined) {
        params.set('startTime', String(filters.startTime));
      }
      if (filters?.endTime !== undefined) {
        params.set('endTime', String(filters.endTime));
      }
      return request<AuditLogPage>(`/api/v1/audit/logs?${params.toString()}`);
    },
  },

  network: {
    getCallerIp: () => request<GeoIpInfo>('/api/v1/network/caller-ip'),
    lookupIpGeo: (ips: string[]) =>
      request<GeoIpInfo[]>('/api/v1/network/ip-geo', {
        method: 'POST',
        body: JSON.stringify({ ips }),
      }),
    getGeoIpStatus: () => request<GeoIpDbStatus>('/api/v1/network/geoip/status'),
    uploadGeoIpMmdb: (file: File) => {
      const formData = new FormData();
      formData.append('file', file);
      return request<GeoIpDbStatus>('/api/v1/network/geoip/upload', {
        method: 'POST',
        body: formData,
      });
    },
  },

  proxies: {
    list: () => request<ProxyProfile[]>('/api/v1/proxies'),
    create: (payload: ProxySavePayload) =>
      request<ProxyProfile>('/api/v1/proxies', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: ProxySavePayload) =>
      request<ProxyProfile>(`/api/v1/proxies/${id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    toggle: (id: string, enabled: boolean) =>
      request<ProxyProfile>(`/api/v1/proxies/${id}/toggle`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      }),
    delete: (id: string) =>
      request<void>(`/api/v1/proxies/${id}`, {
        method: 'DELETE',
      }),
    test: (id: string, testUrl?: string) =>
      request<ProxyTestResult>(`/api/v1/proxies/${id}/test`, {
        method: 'POST',
        body: JSON.stringify(testUrl ? { testUrl } : {}),
      }),
    testDraft: (payload: ProxyTestDraftPayload) =>
      request<ProxyTestResult>('/api/v1/proxies/test-draft', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
  },

  accounts: {
    list: () => request<CloudAccount[]>('/api/v1/accounts'),
    create: (payload: SaveAccountPayload) =>
      request<CloudAccount>('/api/v1/accounts', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: SaveAccountPayload) =>
      request<CloudAccount>(`/api/v1/accounts/${id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<void>(`/api/v1/accounts/${id}`, {
        method: 'DELETE',
      }),
    test: (id: string) =>
      request<CredentialTestResult>(`/api/v1/accounts/${id}/test`, {
        method: 'POST',
      }),
    testDraft: (payload: SaveAccountPayload) =>
      request<CredentialTestResult>('/api/v1/accounts/test-draft', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    listAliyunRegions: (payload: { accountId?: string; accessKeyId?: string; accessKeySecret?: string }) =>
      request<RegionOption[]>('/api/v1/accounts/aliyun/regions', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    sync: (id: string) =>
      request<AccountSyncSummary>(`/api/v1/accounts/${id}/sync`, {
        method: 'POST',
      }),
  },

  servers: {
    list: (filters?: { accountId?: string; providerType?: string; status?: string; q?: string }) => {
      const params = new URLSearchParams();
      if (filters?.accountId) params.set('accountId', filters.accountId);
      if (filters?.providerType) params.set('providerType', filters.providerType);
      if (filters?.status) params.set('status', filters.status);
      if (filters?.q) params.set('q', filters.q);
      const qs = params.toString();
      return request<ServerInstance[]>(`/api/v1/servers${qs ? `?${qs}` : ''}`);
    },
    syncAll: () =>
      request<AccountSyncSummary[]>('/api/v1/servers/sync-all', {
        method: 'POST',
      }),
    power: (id: string, action: PowerAction) =>
      request<ServerInstance>(`/api/v1/servers/${id}/power`, {
        method: 'POST',
        body: JSON.stringify({ action }),
      }),
    refresh: (id: string) =>
      request<ServerInstance>(`/api/v1/servers/${id}/refresh`, {
        method: 'POST',
      }),
    updateSshConfig: (id: string, payload: ServerSshConfigPayload) =>
      request<ServerInstance>(`/api/v1/servers/${id}/ssh-config`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    testSsh: (id: string, payload?: ServerSshTestPayload) =>
      request<SshTestResult>(`/api/v1/servers/${id}/ssh-test`, {
        method: 'POST',
        body: payload ? JSON.stringify(payload) : undefined,
      }),
  },

  securityGroups: {
    list: (filters?: { accountId?: string; providerType?: string; serverId?: string; q?: string }) => {
      const params = new URLSearchParams();
      if (filters?.accountId) params.set('accountId', filters.accountId);
      if (filters?.providerType) params.set('providerType', filters.providerType);
      if (filters?.serverId) params.set('serverId', filters.serverId);
      if (filters?.q) params.set('q', filters.q);
      const qs = params.toString();
      return request<SecurityGroupSummary[]>(`/api/v1/security-groups${qs ? `?${qs}` : ''}`);
    },
    detail: (id: string) => request<SecurityGroupDetail>(`/api/v1/security-groups/${id}`),
    refresh: (id: string) =>
      request<SecurityGroupDetail>(`/api/v1/security-groups/${id}/refresh`, {
        method: 'POST',
      }),
    addRules: (id: string, rules: AddRuleCommand[]) =>
      request<RuleOperationResult>(`/api/v1/security-groups/${id}/rules`, {
        method: 'POST',
        body: JSON.stringify({ rules }),
      }),
    updateRule: (id: string, ruleId: string, rule: AddRuleCommand) =>
      request<RuleOperationResult>(`/api/v1/security-groups/${id}/rules`, {
        method: 'PUT',
        body: JSON.stringify({ ruleId, rule }),
      }),
    deleteRule: (id: string, direction: string, ruleId: string) => {
      const params = new URLSearchParams({ direction, ruleId });
      return request<RuleOperationResult>(`/api/v1/security-groups/${id}/rules?${params.toString()}`, {
        method: 'DELETE',
      });
    },
    toggleRule: (id: string, ruleId: string, enabled: boolean) =>
      request<RuleOperationResult>(`/api/v1/security-groups/${id}/rules/toggle`, {
        method: 'PATCH',
        body: JSON.stringify({ ruleId, enabled }),
      }),
  },

  rulePresets: {
    list: () => request<RulePreset[]>('/api/v1/rule-presets'),
    create: (payload: { name: string; description?: string; rules: AddRuleCommand[] }) =>
      request<RulePreset>('/api/v1/rule-presets', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: { name: string; description?: string; rules: AddRuleCommand[] }) =>
      request<RulePreset>(`/api/v1/rule-presets/${id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<void>(`/api/v1/rule-presets/${id}`, {
        method: 'DELETE',
      }),
  },

  sshCredentials: {
    list: () => request<SshCredential[]>('/api/v1/ssh/credentials'),
    create: (payload: SaveSshCredentialPayload) =>
      request<SshCredential>('/api/v1/ssh/credentials', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    generate: (payload: GenerateSshKeyPayload) =>
      request<SshCredential>('/api/v1/ssh/credentials/generate', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    update: (id: string, payload: SaveSshCredentialPayload) =>
      request<SshCredential>(`/api/v1/ssh/credentials/${id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      }),
    delete: (id: string) =>
      request<void>(`/api/v1/ssh/credentials/${id}`, {
        method: 'DELETE',
      }),
  },

  ssh: {
    createTicket: (payload: SshWsTicketRequest) =>
      request<SshWsTicketResponse>('/api/v1/ssh/tickets', {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
  },
};

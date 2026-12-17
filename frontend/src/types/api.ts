import type { startAuthentication, startRegistration } from '@simplewebauthn/browser';

export type PasskeyRegistrationOptions = Parameters<typeof startRegistration>[0]['optionsJSON'];
export type PasskeyAuthenticationOptions = Parameters<typeof startAuthentication>[0]['optionsJSON'];

export interface ApiResponse<T> {
  success: boolean;
  code: string;
  message: string;
  data: T;
  timestamp: number;
}

export interface UserSummary {
  id: string;
  username: string;
}

export interface SystemStatus {
  initialized: boolean;
  vaultSealed: boolean;
  authenticated: boolean;
  user: UserSummary | null;
}

export interface TotpSetupInfo {
  secret: string;
  otpAuthUri: string;
}

export interface SetupInitResponse {
  setupToken: string;
  totpSetup: TotpSetupInfo;
}

export interface SetupCompleteResponse {
  accessToken: string;
  expiresAt: number;
  recoveryCodes: string[];
  user: UserSummary;
}

export interface LoginStep1Response {
  preAuthToken: string;
  totpEnabled: boolean;
  passkeyCount: number;
  passkeyOptions: PasskeyAuthenticationOptions | null;
}

export interface LoginSuccessResponse {
  accessToken: string;
  expiresAt: number;
  user: UserSummary;
}

export interface SecurityOverview {
  username: string;
  totpEnabled: boolean;
  passkeyCount: number;
  remainingRecoveryCodes: number;
  vaultUnsealed: boolean;
}

export interface PasskeyItem {
  id: string;
  label: string;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface SessionItem {
  id: string;
  clientType: string;
  deviceName: string;
  ipAddress: string | null;
  countryCode: string | null;
  lastActiveAt: number;
  createdAt: number;
  expiresAt: number;
  current: boolean;
}

export interface AuditLogItem {
  id: number;
  userId: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  clientIp: string | null;
  countryCode: string | null;
  detailJson: string | null;
  createdAt: number;
}

export interface AuditLogPage {
  items: AuditLogItem[];
  total: number;
  page: number;
  size: number;
}

export interface GeoIpInfo {
  ip: string;
  countryCode: string | null;
  countryNameZh: string | null;
  countryNameEn: string | null;
  isPrivate: boolean;
}

export interface GeoIpDbStatus {
  loaded: boolean;
  source: string;
  databaseType: string | null;
  buildEpochMillis: number | null;
  fileSizeBytes: number | null;
}

export type ProxyType = 'http' | 'https' | 'socks5h';

export interface ProxyProfile {
  id: string;
  name: string;
  type: ProxyType;
  host: string;
  port: number;
  hasAuth: boolean;
  username: string | null;
  enabled: boolean;
  lastTestStatus: 'SUCCESS' | 'FAILED' | null;
  lastTestLatencyMs: number | null;
  lastExitIp: string | null;
  lastExitCountry: string | null;
  lastTestError: string | null;
  lastTestedAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface ProxySavePayload {
  name: string;
  type: ProxyType;
  host: string;
  port: number;
  username?: string;
  password?: string;
  clearAuth?: boolean;
  enabled?: boolean;
}

export interface ProxyTestResult {
  reachable: boolean;
  latencyMs: number | null;
  exitIp: string | null;
  exitCountryCode: string | null;
  exitCountryName: string | null;
  testedUrl: string | null;
  errorMessage: string | null;
}

export interface ProxyTestDraftPayload {
  proxyId?: string;
  type: ProxyType;
  host: string;
  port: number;
  username?: string;
  password?: string;
  clearAuth?: boolean;
  testUrl?: string;
}

export type ProviderType = 'ph24' | 'aliyun_ecs' | 'gcp';

export interface CloudAccount {
  id: string;
  name: string;
  providerType: ProviderType;
  proxyId: string | null;
  proxyName: string | null;
  maskedCredential: string | null;
  scope: {
    projectId?: string;
    regions?: string[];
  };
  enabled: boolean;
  lastSyncStatus: 'SUCCESS' | 'FAILED' | null;
  lastSyncError: string | null;
  lastSyncedAt: number | null;
  createdAt: number;
  updatedAt: number;
}

export interface SaveAccountPayload {
  accountId?: string;
  name: string;
  providerType: ProviderType;
  proxyId?: string | null;
  projectId?: string;
  apiToken?: string;
  accessKeyId?: string;
  accessKeySecret?: string;
  serviceAccountJson?: string;
  regions?: string[];
  enabled?: boolean;
}

export interface CredentialTestResult {
  valid: boolean;
  message: string;
}

export interface RegionOption {
  regionId: string;
  localName: string;
}

export interface AccountSyncSummary {
  accountId: string;
  accountName: string;
  serversCount: number;
  securityGroupsCount: number;
  syncedAt: number;
}

export type PowerAction = 'start' | 'stop' | 'force_stop' | 'reboot';

export interface ServerInstance {
  id: string;
  accountId: string;
  accountName: string;
  providerType: ProviderType;
  resourceKind: 'aliyun_ecs' | 'ph24_vps' | 'ph24_cloud' | 'gcp_gce';
  remoteId: string;
  name: string;
  hostname: string | null;
  status: string;
  region: string | null;
  cpuCores: number | null;
  memoryMib: number | null;
  diskGib: number | null;
  osName: string | null;
  ipv4Public: string | null;
  ipv6Public: string | null;
  ipv4Private: string | null;
  countryCode: string | null;
  securityGroupIds: string[];
  syncedAt: number;
  sshHostOverride: string | null;
  sshPort: number;
  sshUsername: string;
  sshCredentialId: string | null;
  sshCredentialName: string | null;
  sshProxyId: string | null;
  sshProxyName: string | null;
  sshHostKeyFingerprint: string | null;
  sshConfigured: boolean;
}

export interface SecurityGroupSummary {
  id: string;
  accountId: string;
  accountName: string;
  providerType: ProviderType;
  resourceKind: 'aliyun_sg' | 'ph24_vps_fw' | 'ph24_cloud_fw' | 'gcp_ngfw_policy' | 'gcp_vpc_firewall';
  remoteId: string;
  name: string;
  region: string | null;
  description: string | null;
  defaultInboundPolicy: string | null;
  defaultOutboundPolicy: string | null;
  rulesCount: number;
  boundServerIds: string[];
  syncedAt: number;
}

export interface SecurityGroupRule {
  ruleId: string;
  direction: 'inbound' | 'outbound';
  action: 'allow' | 'drop';
  ipVersion: 'ipv4' | 'ipv6';
  protocol: string;
  portRange: string;
  cidr: string | null;
  countryCode: string | null;
  countryName: string | null;
  remoteGroup: string | null;
  priority: number | null;
  description: string | null;
  disabled?: boolean;
}

export interface SecurityGroupDetail extends Omit<SecurityGroupSummary, 'rulesCount'> {
  rules: SecurityGroupRule[];
  pendingRuleIds?: string[];
}

export interface RuleOperationResult {
  group: SecurityGroupDetail;
  warnings: string[];
}

export interface AddRuleCommand {
  direction: 'inbound' | 'outbound';
  action: 'allow' | 'drop';
  protocol: string;
  portRange: string;
  cidr: string;
  priority?: number;
  description?: string;
}

export interface RulePreset {
  id: string;
  name: string;
  description: string;
  builtin: boolean;
  rules: AddRuleCommand[];
  createdAt: number;
  updatedAt: number;
}

export type SshAuthType = 'password' | 'private_key';

export interface SshCredential {
  id: string;
  name: string;
  authType: SshAuthType;
  defaultUsername: string | null;
  publicKey: string | null;
  keyAlgorithm: string | null;
  fingerprint: string | null;
  description: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface SaveSshCredentialPayload {
  name: string;
  authType: SshAuthType;
  defaultUsername?: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  description?: string;
}

export interface GenerateSshKeyPayload {
  name: string;
  defaultUsername?: string;
  comment?: string;
  description?: string;
}

export interface ServerSshConfigPayload {
  sshHostOverride?: string | null;
  sshPort: number;
  sshUsername: string;
  sshCredentialId?: string | null;
  sshProxyId?: string | null;
  resetHostKeyFingerprint?: boolean;
}

export interface ServerSshTestPayload extends Partial<ServerSshConfigPayload> {
  proxyOverrideProvided?: boolean;
}

export interface SshTestResult {
  reachable: boolean;
  latencyMs: number | null;
  hostFingerprint: string | null;
  serverBanner: string | null;
  proxyUsed: string | null;
  errorMessage: string | null;
}

export interface SshWsTicketRequest {
  serverId: string;
  host?: string;
  port?: number;
  username?: string;
  credentialId?: string;
  proxyId?: string;
  cols?: number;
  rows?: number;
}

export interface SshWsTicketResponse {
  ticket: string;
  wsPath: string;
  expiresAt: number;
}

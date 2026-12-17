export interface AuditActionMeta {
  label: string;
  color: string;
}

export const AUDIT_ACTION_MAP: Record<string, AuditActionMeta> = {
  'setup.admin_created': { label: '创建管理员', color: 'blue' },
  'setup.totp_bound': { label: '初始化绑定 TOTP', color: 'blue' },
  'setup.passkey_bound': { label: '初始化绑定 Passkey', color: 'blue' },
  'setup.completed': { label: '完成系统初始化', color: 'success' },

  'auth.login.success': { label: '登录成功', color: 'success' },
  'auth.login.failed_step1': { label: '登录失败（密码错误）', color: 'error' },
  'auth.login.failed_2fa': { label: '登录失败（二次验证）', color: 'error' },
  'auth.logout': { label: '退出登录', color: 'default' },
  'vault.sealed': { label: '锁定系统', color: 'warning' },
  'vault.unsealed': { label: '解锁系统', color: 'success' },

  'security.passkey.added': { label: '添加 Passkey', color: 'blue' },
  'security.passkey.renamed': { label: '重命名 Passkey', color: 'blue' },
  'security.passkey.removed': { label: '移除 Passkey', color: 'warning' },
  'security.totp.enabled': { label: '启用/重置 TOTP', color: 'blue' },
  'security.totp.disabled': { label: '关闭 TOTP', color: 'warning' },
  'security.recovery_codes.regenerated': { label: '重置应急恢复码', color: 'warning' },
  'security.password.changed': { label: '修改主密码', color: 'warning' },
  'security.session.revoked': { label: '下线设备会话', color: 'warning' },
  'security.session.batch_revoked': { label: '批量下线设备会话', color: 'warning' },
  'security.session.revoked_others': { label: '下线其他全部会话', color: 'warning' },

  'proxy.created': { label: '新增代理节点', color: 'blue' },
  'proxy.updated': { label: '更新代理节点', color: 'blue' },
  'proxy.toggled': { label: '切换代理状态', color: 'blue' },
  'proxy.deleted': { label: '删除代理节点', color: 'warning' },
  'proxy.tested': { label: '测试代理连通性', color: 'cyan' },
  'network.geoip.updated': { label: '更新 GeoIP 数据库', color: 'blue' },

  'account.created': { label: '添加云账号', color: 'blue' },
  'account.updated': { label: '更新云账号', color: 'blue' },
  'account.deleted': { label: '删除云账号', color: 'warning' },
  'account.synced': { label: '同步云账号资源', color: 'cyan' },

  'server.power': { label: '服务器电源操作', color: 'purple' },
  'server.ssh_config_updated': { label: '更新 SSH 配置', color: 'blue' },
  'server.ssh_tested': { label: '测试 SSH 连通性', color: 'cyan' },

  'sg.rules.added': { label: '添加安全组规则', color: 'purple' },
  'sg.rule.updated': { label: '编辑安全组规则', color: 'blue' },
  'sg.rule.deleted': { label: '删除安全组规则', color: 'warning' },
  'sg.rule.toggled': { label: '启停安全组规则', color: 'cyan' },
  'preset.created': { label: '新建规则预设', color: 'blue' },
  'preset.updated': { label: '更新规则预设', color: 'blue' },
  'preset.deleted': { label: '删除规则预设', color: 'warning' },

  'ssh_credential.created': { label: '新增 SSH 凭证', color: 'blue' },
  'ssh_credential.generated': { label: '生成 Ed25519 密钥', color: 'blue' },
  'ssh_credential.updated': { label: '更新 SSH 凭证', color: 'blue' },
  'ssh_credential.deleted': { label: '删除 SSH 凭证', color: 'warning' },
  'ssh.session_started': { label: '开启 Web SSH 会话', color: 'purple' },
  'ssh.session_closed': { label: '关闭 Web SSH 会话', color: 'default' },
};

export const AUDIT_TARGET_MAP: Record<string, string> = {
  cloud_account: '云账号',
  server: '云服务器',
  security_group: '安全组',
  rule_preset: '规则预设',
  proxy: '代理节点',
  ssh_credential: 'SSH 凭证',
  passkey: 'Passkey',
  session: '会话',
  user: '用户',
  vault: '系统',
  geoip: 'GeoIP 库',
};

export function getAuditActionMeta(action: string): AuditActionMeta {
  return AUDIT_ACTION_MAP[action] ?? { label: action, color: 'default' };
}

export function getAuditTargetTypeLabel(targetType: string | null): string {
  if (!targetType) return '-';
  return AUDIT_TARGET_MAP[targetType] ?? targetType;
}

export function formatAuditTarget(targetType: string | null, targetId: string | null): string {
  if (!targetType) return '-';
  const typeLabel = AUDIT_TARGET_MAP[targetType] ?? targetType;
  return targetId ? `${typeLabel} · ${targetId}` : typeLabel;
}

export const AUDIT_ACTION_OPTIONS: Array<{ label: string; value: string }> = [
  { label: '全部操作', value: '' },
  ...Object.entries(AUDIT_ACTION_MAP).map(([value, meta]) => ({
    label: meta.label,
    value,
  })),
];

export const AUDIT_TARGET_TYPE_OPTIONS: Array<{ label: string; value: string }> = [
  { label: '全部类型', value: '' },
  ...Object.entries(AUDIT_TARGET_MAP).map(([value, label]) => ({
    label,
    value,
  })),
];

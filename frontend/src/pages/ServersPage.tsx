import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ClockCircleOutlined,
  CloudServerOutlined,
  CodeOutlined,
  DesktopOutlined,
  EnvironmentOutlined,
  GlobalOutlined,
  MoreOutlined,
  PauseCircleOutlined,
  PlayCircleOutlined,
  PoweroffOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  SyncOutlined,
} from '@ant-design/icons';
import {
  App as AntdApp,
  Button,
  Card,
  Dropdown,
  Empty,
  Input,
  Pagination,
  Select,
  Skeleton,
  Space,
  Spin,
  Tag,
  Tooltip,
  Typography,
  theme,
} from 'antd';
import type { MenuProps } from 'antd';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import { IpWithFlag } from '../components/IpWithFlag';
import { ServerSshConfigModal } from '../components/ServerSshConfigModal';
import type { CloudAccount, PowerAction, ProviderType, ServerInstance } from '../types/api';
import { formatTimestamp } from '../utils/format';
import { getProviderMeta, PROVIDER_FILTER_OPTIONS } from '../utils/providers';

function statusColor(status: string): string {
  const s = status.toLowerCase();
  if (s === 'running') return 'success';
  if (s === 'stopped') return 'default';
  if (s.includes('error') || s === 'suspended') return 'error';
  return 'processing';
}

function resourceKindLabel(kind: ServerInstance['resourceKind']): string {
  if (kind === 'aliyun_ecs') return 'ECS';
  if (kind === 'ph24_vps') return 'VPS';
  if (kind === 'gcp_gce') return 'GCE';
  return 'Cloud';
}

function formatSpecs(record: ServerInstance): string {
  const parts: string[] = [];
  if (record.cpuCores) parts.push(`${record.cpuCores} vCPU`);
  if (record.memoryMib) {
    parts.push(`${(record.memoryMib / 1024).toFixed(record.memoryMib % 1024 === 0 ? 0 : 1)} GiB`);
  }
  if (record.diskGib) parts.push(`${record.diskGib} GiB`);
  return parts.length > 0 ? parts.join(' · ') : '-';
}

export const ServersPage: React.FC = () => {
  const { message, modal } = AntdApp.useApp();
  const { token } = theme.useToken();
  const navigate = useNavigate();

  const [servers, setServers] = useState<ServerInstance[]>([]);
  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncingAll, setSyncingAll] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [sshConfigServer, setSshConfigServer] = useState<ServerInstance | null>(null);

  const [accountId, setAccountId] = useState<string | undefined>();
  const [providerType, setProviderType] = useState<ProviderType | undefined>();
  const [statusFilter, setStatusFilter] = useState<string | undefined>();
  const [q, setQ] = useState('');

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(12);

  const loadServers = useCallback(async () => {
    setLoading(true);
    try {
      const [srvList, accList] = await Promise.all([
        api.servers.list({ accountId, providerType, status: statusFilter, q: q.trim() || undefined }),
        api.accounts.list(),
      ]);
      setServers(srvList);
      setAccounts(accList);
    } finally {
      setLoading(false);
    }
  }, [accountId, providerType, statusFilter, q]);

  useEffect(() => {
    void loadServers();
  }, [loadServers]);

  useEffect(() => {
    setPage(1);
  }, [accountId, providerType, statusFilter, q]);

  const safePage = useMemo(() => {
    const maxPage = Math.max(1, Math.ceil(servers.length / pageSize));
    return Math.min(page, maxPage);
  }, [servers.length, pageSize, page]);

  const pagedServers = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return servers.slice(start, start + pageSize);
  }, [servers, safePage, pageSize]);

  const runningCount = useMemo(
    () => servers.filter((s) => s.status.toLowerCase() === 'running').length,
    [servers],
  );

  const handleSyncAll = async () => {
    setSyncingAll(true);
    try {
      const summaries = await api.servers.syncAll();
      const totalSrv = summaries.reduce((acc, s) => acc + s.serversCount, 0);
      message.success(`已同步 ${summaries.length} 个账号，共 ${totalSrv} 台云服务器`);
      await loadServers();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '全量同步失败');
    } finally {
      setSyncingAll(false);
    }
  };

  const handlePower = async (record: ServerInstance, action: PowerAction) => {
    setBusyId(record.id);
    try {
      await api.servers.power(record.id, action);
      message.success(`已下发 ${action} 指令至 ${record.name}`);
      await loadServers();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '电源指令执行失败');
    } finally {
      setBusyId(null);
    }
  };

  const confirmPower = (record: ServerInstance, action: PowerAction, label: string, content?: string) => {
    modal.confirm({
      title: `确认${label} ${record.name}？`,
      content,
      okType: action === 'force_stop' ? 'danger' : 'primary',
      okText: `确认${label}`,
      cancelText: '取消',
      onOk: () => handlePower(record, action),
    });
  };

  const handleRefreshOne = async (record: ServerInstance) => {
    setBusyId(record.id);
    try {
      await api.servers.refresh(record.id);
      message.success(`已刷新 ${record.name}`);
      await loadServers();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '刷新失败');
    } finally {
      setBusyId(null);
    }
  };

  const buildMoreMenuItems = (record: ServerInstance): MenuProps['items'] => [
    {
      key: 'ssh-config',
      icon: <SettingOutlined />,
      label: 'SSH 连接配置',
      onClick: () => setSshConfigServer(record),
    },
    { type: 'divider' },
    {
      key: 'start',
      icon: <PlayCircleOutlined />,
      label: '开机',
      onClick: () => confirmPower(record, 'start', '开机'),
    },
    {
      key: 'stop',
      icon: <PauseCircleOutlined />,
      label: '关机',
      onClick: () => confirmPower(record, 'stop', '关机'),
    },
    {
      key: 'reboot',
      icon: <ReloadOutlined />,
      label: '重启',
      onClick: () => confirmPower(record, 'reboot', '重启'),
    },
    {
      key: 'force_stop',
      icon: <PoweroffOutlined />,
      label: '强制断电',
      danger: true,
      onClick: () => confirmPower(record, 'force_stop', '强制断电', '可能导致未落盘数据丢失。'),
    },
  ];

  const renderServerCard = (record: ServerInstance) => {
    const isBusy = busyId === record.id;
    const meta = getProviderMeta(record.providerType);
    const hasAnyIp = Boolean(record.ipv4Public || record.ipv6Public || record.ipv4Private);

    return (
      <Card
        key={record.id}
        hoverable
        className="server-instance-card"
        styles={{
          body: {
            padding: 16,
            height: '100%',
            display: 'flex',
            flexDirection: 'column',
            gap: 12,
          },
        }}
      >
        {/* 头部：实例名称、状态、厂商与地域 */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 8 }}>
            <div style={{ minWidth: 0, flex: 1 }}>
              <Typography.Text strong ellipsis={{ tooltip: record.name }} style={{ fontSize: 15, display: 'block' }}>
                {record.name}
              </Typography.Text>
              <Typography.Text
                type="secondary"
                ellipsis={{ tooltip: `${record.remoteId} · ${record.accountName}` }}
                style={{ fontSize: 12, display: 'block', marginTop: 2 }}
              >
                {record.remoteId} · {record.accountName}
              </Typography.Text>
            </div>
            <Tag color={statusColor(record.status)} style={{ marginInlineEnd: 0, flexShrink: 0 }}>
              {record.status}
            </Tag>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
            <Tag color={meta.color} variant="filled" style={{ marginInlineEnd: 0 }}>
              {meta.label}
            </Tag>
            <Tag variant="filled" style={{ marginInlineEnd: 0 }}>
              {resourceKindLabel(record.resourceKind)}
            </Tag>
            <Typography.Text
              type="secondary"
              ellipsis={{ tooltip: record.region ?? '-' }}
              style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 4, minWidth: 0 }}
            >
              <EnvironmentOutlined />
              <span>{record.region ?? '-'}</span>
            </Typography.Text>
          </div>
        </div>

        {/* 规格与操作系统 */}
        <div
          style={{
            background: token.colorFillQuaternary,
            borderRadius: token.borderRadius,
            padding: '10px 12px',
            display: 'flex',
            flexDirection: 'column',
            gap: 4,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 13, fontWeight: 500 }}>
            <DesktopOutlined style={{ color: token.colorTextSecondary, flexShrink: 0 }} />
            <Typography.Text ellipsis={{ tooltip: formatSpecs(record) }} style={{ fontWeight: 500 }}>
              {formatSpecs(record)}
            </Typography.Text>
          </div>
          <Typography.Text
            type="secondary"
            ellipsis={{ tooltip: record.osName ?? '-' }}
            style={{ fontSize: 12, paddingLeft: 19 }}
          >
            {record.osName ?? '-'}
          </Typography.Text>
        </div>

        {/* 网络 / IP 信息 */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: token.colorTextSecondary }}>
            <GlobalOutlined />
            <span>公网 / 内网 IP</span>
          </div>
          {hasAnyIp ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, paddingLeft: 2, minWidth: 0 }}>
              {record.ipv4Public && (
                <div style={{ overflow: 'hidden' }}>
                  <IpWithFlag ip={record.ipv4Public} countryCode={record.countryCode} copyable />
                </div>
              )}
              {record.ipv6Public && (
                <div style={{ overflow: 'hidden', maxWidth: '100%' }}>
                  <IpWithFlag ip={record.ipv6Public} countryCode={record.countryCode} copyable />
                </div>
              )}
              {record.ipv4Private && (
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  内网: {record.ipv4Private}
                </Typography.Text>
              )}
            </div>
          ) : (
            <Typography.Text type="secondary" style={{ fontSize: 12, paddingLeft: 2 }}>
              -
            </Typography.Text>
          )}
        </div>

        {/* 底部：同步时间与操作栏 */}
        <div
          style={{
            marginTop: 'auto',
            paddingTop: 12,
            borderTop: `1px solid ${token.colorBorderSecondary}`,
            display: 'flex',
            flexDirection: 'column',
            gap: 10,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: token.colorTextSecondary }}>
            <ClockCircleOutlined />
            <span>同步于 {formatTimestamp(record.syncedAt)}</span>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
            <Space size={6} wrap>
              <Button
                size="small"
                type="primary"
                ghost
                icon={<CodeOutlined />}
                onClick={() => {
                  if (record.sshConfigured) {
                    navigate(`/terminal?serverId=${encodeURIComponent(record.id)}`);
                  } else {
                    setSshConfigServer(record);
                  }
                }}
              >
                终端
              </Button>
              <Button
                size="small"
                icon={<SafetyCertificateOutlined />}
                onClick={() =>
                  navigate(
                    `/security-groups?serverId=${encodeURIComponent(record.remoteId)}&accountId=${encodeURIComponent(record.accountId)}`,
                  )
                }
              >
                安全组
              </Button>
            </Space>

            <Space size={6}>
              <Tooltip title="同步实例状态">
                <Button
                  size="small"
                  icon={<SyncOutlined />}
                  loading={isBusy}
                  aria-label="同步实例状态"
                  onClick={() => void handleRefreshOne(record)}
                />
              </Tooltip>
              <Dropdown menu={{ items: buildMoreMenuItems(record) }} trigger={['click']}>
                <Tooltip title="更多操作">
                  <Button size="small" icon={<MoreOutlined />} loading={isBusy} aria-label="更多操作" />
                </Tooltip>
              </Dropdown>
            </Space>
          </div>
        </div>
      </Card>
    );
  };

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      {/* 页面头部 */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
        <Space size={10} align="center">
          <Typography.Title level={4} style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: 8 }}>
            <CloudServerOutlined />
            <span>云服务器实例</span>
          </Typography.Title>
          {!loading && (
            <Tag variant="filled" style={{ marginInlineEnd: 0 }}>
              运行中 {runningCount} / 共 {servers.length} 台
            </Tag>
          )}
        </Space>

        <Button type="primary" icon={<SyncOutlined />} loading={syncingAll} onClick={() => void handleSyncAll()}>
          同步全部
        </Button>
      </div>

      {/* 筛选栏 */}
      <Card styles={{ body: { padding: '12px 16px' } }}>
        <Space wrap size={[12, 12]} style={{ width: '100%' }}>
          <Select
            allowClear
            style={{ width: 180 }}
            placeholder="全部云账号"
            value={accountId}
            onChange={setAccountId}
            options={accounts.map((a) => ({ label: a.name, value: a.id }))}
          />
          <Select
            allowClear
            style={{ width: 150 }}
            placeholder="全部厂商"
            value={providerType}
            onChange={(v: ProviderType | undefined) => setProviderType(v)}
            options={PROVIDER_FILTER_OPTIONS}
          />
          <Select
            allowClear
            style={{ width: 130 }}
            placeholder="全部状态"
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { label: 'running', value: 'running' },
              { label: 'stopped', value: 'stopped' },
            ]}
          />
          <Input.Search
            allowClear
            style={{ width: 240 }}
            placeholder="搜索名称 / IP / ID"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onSearch={() => void loadServers()}
          />
        </Space>
      </Card>

      {/* 响应式卡片网格 */}
      {loading && servers.length === 0 ? (
        <div className="server-card-grid">
          {Array.from({ length: 6 }).map((_, idx) => (
            <Card key={idx} styles={{ body: { padding: 16 } }}>
              <Skeleton active paragraph={{ rows: 4 }} />
            </Card>
          ))}
        </div>
      ) : servers.length === 0 ? (
        <Card>
          <Empty description="暂无云服务器实例" />
        </Card>
      ) : (
        <Spin spinning={loading}>
          <div className="server-card-grid">{pagedServers.map(renderServerCard)}</div>

          {servers.length > pageSize || pageSize !== 12 ? (
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 16 }}>
              <Pagination
                current={safePage}
                pageSize={pageSize}
                total={servers.length}
                showSizeChanger
                pageSizeOptions={['12', '24', '36', '48']}
                showTotal={(total) => `共 ${total} 台实例`}
                onChange={(nextPage, nextSize) => {
                  setPage(nextPage);
                  setPageSize(nextSize);
                }}
              />
            </div>
          ) : null}
        </Spin>
      )}

      <ServerSshConfigModal
        open={Boolean(sshConfigServer)}
        server={sshConfigServer}
        onClose={() => setSshConfigServer(null)}
        onSaved={(updated) => {
          setServers((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
        }}
        onSaveAndConnect={(updated) => {
          setServers((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
          setSshConfigServer(null);
          navigate(`/terminal?serverId=${encodeURIComponent(updated.id)}`);
        }}
      />
    </Space>
  );
};

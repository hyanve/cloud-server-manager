import React, { useCallback, useEffect, useState } from 'react';
import {
  CloudServerOutlined,
  CodeOutlined,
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
  Input,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { MenuProps } from 'antd';
import type { ColumnsType } from 'antd/es/table';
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

export const ServersPage: React.FC = () => {
  const { message, modal } = AntdApp.useApp();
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

  const columns: ColumnsType<ServerInstance> = [
    {
      title: '实例名称',
      render: (_, record) => (
        <Space orientation="vertical" size={0}>
          <Space size={6}>
            <span style={{ fontWeight: 500 }}>{record.name}</span>
            <Tag variant="filled">{resourceKindLabel(record.resourceKind)}</Tag>
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {record.remoteId} · {record.accountName}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '云厂商 / 地域',
      width: 160,
      render: (_, record) => {
        const meta = getProviderMeta(record.providerType);
        return (
          <Space orientation="vertical" size={2}>
            <Tag color={meta.color} variant="filled">
              {meta.label}
            </Tag>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {record.region ?? '-'}
            </Typography.Text>
          </Space>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 110,
      render: (val: string) => <Tag color={statusColor(val)}>{val}</Tag>,
    },
    {
      title: '规格 / 系统',
      width: 210,
      render: (_, record) => {
        const parts: string[] = [];
        if (record.cpuCores) parts.push(`${record.cpuCores} vCPU`);
        if (record.memoryMib) parts.push(`${(record.memoryMib / 1024).toFixed(record.memoryMib % 1024 === 0 ? 0 : 1)} GiB`);
        if (record.diskGib) parts.push(`${record.diskGib} GiB`);
        return (
          <Space orientation="vertical" size={0}>
            <span>{parts.length > 0 ? parts.join(' · ') : '-'}</span>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {record.osName ?? '-'}
            </Typography.Text>
          </Space>
        );
      },
    },
    {
      title: '公网 / 内网 IP',
      width: 220,
      render: (_, record) => (
        <Space orientation="vertical" size={4}>
          {record.ipv4Public && (
            <IpWithFlag ip={record.ipv4Public} countryCode={record.countryCode} copyable />
          )}
          {record.ipv6Public && (
            <IpWithFlag ip={record.ipv6Public} countryCode={record.countryCode} copyable />
          )}
          {record.ipv4Private && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              内网: {record.ipv4Private}
            </Typography.Text>
          )}
          {!record.ipv4Public && !record.ipv6Public && !record.ipv4Private && '-'}
        </Space>
      ),
    },
    {
      title: '同步时间',
      dataIndex: 'syncedAt',
      width: 165,
      render: (v: number) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatTimestamp(v)}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      width: 240,
      render: (_, record) => {
        const isBusy = busyId === record.id;
        const moreMenuItems: MenuProps['items'] = [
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

        return (
          <Space size={4} align="center">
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
              onClick={() => navigate(`/security-groups?serverId=${encodeURIComponent(record.remoteId)}&accountId=${encodeURIComponent(record.accountId)}`)}
            >
              安全组
            </Button>
            <Button
              size="small"
              icon={<SyncOutlined />}
              loading={isBusy}
              title="同步实例状态"
              onClick={() => void handleRefreshOne(record)}
            />
            <Dropdown menu={{ items: moreMenuItems }} trigger={['click']}>
              <Button size="small" icon={<MoreOutlined />} loading={isBusy} title="更多操作" />
            </Dropdown>
          </Space>
        );
      },
    },
  ];

  return (
    <Card
      title={
        <Space>
          <CloudServerOutlined />
          <span>云服务器实例</span>
        </Space>
      }
      extra={
        <Space wrap>
          <Select
            allowClear
            style={{ width: 170 }}
            placeholder="全部云账号"
            value={accountId}
            onChange={setAccountId}
            options={accounts.map((a) => ({ label: a.name, value: a.id }))}
          />
          <Select
            allowClear
            style={{ width: 140 }}
            placeholder="全部厂商"
            value={providerType}
            onChange={(v: ProviderType | undefined) => setProviderType(v)}
            options={PROVIDER_FILTER_OPTIONS}
          />
          <Select
            allowClear
            style={{ width: 120 }}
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
            style={{ width: 200 }}
            placeholder="搜索名称 / IP / ID"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onSearch={() => void loadServers()}
          />
          <Button type="primary" icon={<SyncOutlined />} loading={syncingAll} onClick={() => void handleSyncAll()}>
            同步全部
          </Button>
        </Space>
      }
    >
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={servers}
        pagination={{ pageSize: 20, showSizeChanger: true }}
      />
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
    </Card>
  );
};

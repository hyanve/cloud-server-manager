import React, { useCallback, useEffect, useState } from 'react';
import {
  ApiOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  CloudOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  SyncOutlined,
  UploadOutlined,
} from '@ant-design/icons';
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Form,
  Input,
  Modal,
  Popconfirm,
  Popover,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  Upload,
  theme,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import type {
  CloudAccount,
  CredentialTestResult,
  ProviderType,
  ProxyProfile,
  RegionOption,
  SaveAccountPayload,
} from '../types/api';
import { formatTimestamp } from '../utils/format';
import { getProviderMeta, PROVIDER_SELECT_OPTIONS, supportsProviderProxy } from '../utils/providers';

const DEFAULT_ALIYUN_REGIONS: RegionOption[] = [
  { regionId: 'cn-hangzhou', localName: '华东1（杭州）' },
  { regionId: 'cn-shanghai', localName: '华东2（上海）' },
  { regionId: 'cn-beijing', localName: '华北2（北京）' },
  { regionId: 'cn-shenzhen', localName: '华南1（深圳）' },
  { regionId: 'cn-hongkong', localName: '中国香港' },
  { regionId: 'ap-southeast-1', localName: '新加坡' },
  { regionId: 'ap-northeast-1', localName: '日本（东京）' },
];

export const AccountsPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const { token } = theme.useToken();

  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [proxies, setProxies] = useState<ProxyProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<CloudAccount | null>(null);
  const [saving, setSaving] = useState(false);
  const [testingDraft, setTestingDraft] = useState(false);
  const [draftResult, setDraftResult] = useState<CredentialTestResult | null>(null);
  const [regionOptions, setRegionOptions] = useState<RegionOption[]>(DEFAULT_ALIYUN_REGIONS);
  const [loadingRegions, setLoadingRegions] = useState(false);
  const [form] = Form.useForm<SaveAccountPayload>();

  const providerWatched = Form.useWatch('providerType', form);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [accList, proxyList] = await Promise.all([api.accounts.list(), api.proxies.list()]);
      setAccounts(accList);
      setProxies(proxyList);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const openCreateModal = () => {
    setEditing(null);
    setDraftResult(null);
    setRegionOptions(DEFAULT_ALIYUN_REGIONS);
    form.resetFields();
    form.setFieldsValue({
      providerType: 'ph24',
      enabled: true,
      regions: ['cn-hangzhou'],
    });
    setModalOpen(true);
  };

  const openEditModal = (record: CloudAccount) => {
    setEditing(record);
    setDraftResult(null);
    setRegionOptions(DEFAULT_ALIYUN_REGIONS);
    form.resetFields();
    form.setFieldsValue({
      name: record.name,
      providerType: record.providerType,
      proxyId: record.proxyId ?? undefined,
      projectId: record.scope.projectId,
      regions: record.scope.regions ?? ['cn-hangzhou'],
      enabled: record.enabled,
      apiToken: '',
      accessKeyId: '',
      accessKeySecret: '',
      serviceAccountJson: '',
    });
    setModalOpen(true);
  };

  const tryAutofillGcpProjectId = (rawJson: string) => {
    const trimmed = rawJson.trim();
    if (!trimmed.startsWith('{')) return;
    try {
      const parsed = JSON.parse(trimmed) as { project_id?: unknown };
      const currentProject = form.getFieldValue('projectId');
      if (
        typeof parsed.project_id === 'string' &&
        parsed.project_id.trim() &&
        (!currentProject || !String(currentProject).trim())
      ) {
        form.setFieldValue('projectId', parsed.project_id.trim());
      }
    } catch {
      // Ignore partial JSON while typing/pasting
    }
  };

  const handleGcpJsonFileUpload = (file: File) => {
    void file
      .text()
      .then((content) => {
        form.setFieldValue('serviceAccountJson', content);
        tryAutofillGcpProjectId(content);
        message.success(`已导入 ${file.name}`);
      })
      .catch(() => {
        message.error('读取 JSON 文件失败');
      });
    return false;
  };

  const renderHelpLabel = (
    text: string,
    popoverTitle: string,
    popoverContent: React.ReactNode,
    overlayMaxWidth?: number,
  ) => (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
      <span>{text}</span>
      <Popover
        title={popoverTitle}
        trigger={['hover', 'click']}
        overlayStyle={overlayMaxWidth ? { maxWidth: overlayMaxWidth } : undefined}
        content={popoverContent}
      >
        <QuestionCircleOutlined
          onClick={(e) => e.preventDefault()}
          style={{
            color: token.colorTextDescription,
            cursor: 'pointer',
            display: 'inline-flex',
            alignItems: 'center',
          }}
        />
      </Popover>
    </span>
  );

  const handleSave = async (values: SaveAccountPayload) => {
    setSaving(true);
    try {
      const payload: SaveAccountPayload = {
        ...values,
        proxyId: supportsProviderProxy(values.providerType) ? values.proxyId || null : null,
      };
      if (editing) {
        await api.accounts.update(editing.id, payload);
        message.success('云账号已更新');
      } else {
        await api.accounts.create(payload);
        message.success('云账号已添加');
      }
      setModalOpen(false);
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleTestDraft = async () => {
    const values = form.getFieldsValue();
    setTestingDraft(true);
    setDraftResult(null);
    try {
      const res = await api.accounts.testDraft({
        ...values,
        accountId: editing?.id,
      });
      setDraftResult(res);
    } catch (err) {
      setDraftResult({
        valid: false,
        message: err instanceof ApiError ? err.message : '凭证校验失败',
      });
    } finally {
      setTestingDraft(false);
    }
  };

  const handleFetchAliyunRegions = async () => {
    const values = form.getFieldsValue();
    setLoadingRegions(true);
    try {
      const regions = await api.accounts.listAliyunRegions({
        accountId: editing?.id,
        accessKeyId: values.accessKeyId,
        accessKeySecret: values.accessKeySecret,
      });
      if (regions.length > 0) {
        setRegionOptions(regions);
        message.success(`已拉取 ${regions.length} 个阿里云可用地域`);
      }
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '拉取地域列表失败');
    } finally {
      setLoadingRegions(false);
    }
  };

  const handleTestSaved = async (record: CloudAccount) => {
    setTestingId(record.id);
    try {
      const res = await api.accounts.test(record.id);
      if (res.valid) {
        message.success(res.message);
      } else {
        message.error(res.message);
      }
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '测试失败');
    } finally {
      setTestingId(null);
    }
  };

  const handleSync = async (record: CloudAccount) => {
    setSyncingId(record.id);
    try {
      const res = await api.accounts.sync(record.id);
      message.success(`同步完成：${res.serversCount} 台服务器，${res.securityGroupsCount} 个安全组/防火墙`);
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '同步失败');
      await loadData();
    } finally {
      setSyncingId(null);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.accounts.delete(id);
      message.success('云账号及其本地缓存已删除');
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '删除失败');
    }
  };

  const columns: ColumnsType<CloudAccount> = [
    {
      title: '账号名称',
      dataIndex: 'name',
      render: (val: string, record) => (
        <Space orientation="vertical" size={0}>
          <span style={{ fontWeight: 500 }}>{val}</span>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {record.maskedCredential ?? '****'}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '云厂商',
      dataIndex: 'providerType',
      width: 130,
      render: (val: ProviderType) => {
        const meta = getProviderMeta(val);
        return (
          <Tag color={meta.color} variant="filled">
            {meta.label}
          </Tag>
        );
      },
    },
    {
      title: '范围 (Project / Regions)',
      render: (_, record) =>
        record.providerType === 'aliyun_ecs' ? (
          <Space wrap size={4}>
            {(record.scope.regions ?? []).map((r) => (
              <Tag key={r}>{r}</Tag>
            ))}
          </Space>
        ) : (
          <Typography.Text code>{record.scope.projectId ?? '-'}</Typography.Text>
        ),
    },
    {
      title: 'API 出口',
      width: 150,
      render: (_, record) =>
        !supportsProviderProxy(record.providerType) ? (
          <Tag variant="filled">直连</Tag>
        ) : record.proxyName ? (
          <Tag color="blue" variant="filled">
            {record.proxyName}
          </Tag>
        ) : (
          <Tag variant="filled">直连</Tag>
        ),
    },
    {
      title: '最近同步',
      width: 210,
      render: (_, record) => {
        if (!record.lastSyncStatus) {
          return <Typography.Text type="secondary">尚未同步</Typography.Text>;
        }
        return (
          <Space orientation="vertical" size={2}>
            {record.lastSyncStatus === 'SUCCESS' ? (
              <Tag icon={<CheckCircleOutlined />} color="success">
                同步成功
              </Tag>
            ) : (
              <Tooltip title={record.lastSyncError}>
                <Tag icon={<CloseCircleOutlined />} color="error">
                  同步失败
                </Tag>
              </Tooltip>
            )}
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {formatTimestamp(record.lastSyncedAt)}
            </Typography.Text>
          </Space>
        );
      },
    },
    {
      title: '操作',
      width: 260,
      render: (_, record) => (
        <Space>
          <Button
            size="small"
            type="primary"
            ghost
            icon={<SyncOutlined />}
            loading={syncingId === record.id}
            onClick={() => void handleSync(record)}
          >
            同步
          </Button>
          <Button
            size="small"
            icon={<ApiOutlined />}
            loading={testingId === record.id}
            onClick={() => void handleTestSaved(record)}
          >
            测试
          </Button>
          <Button size="small" icon={<EditOutlined />} onClick={() => openEditModal(record)} />
          <Popconfirm
            title="确认删除该云账号？"
            description="将同时清理该账号缓存的服务器与安全组数据（不影响云端实际资源）。"
            onConfirm={() => void handleDelete(record.id)}
          >
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <Space orientation="vertical" size="large" style={{ width: '100%' }}>
      <Card
        title={
          <Space>
            <CloudOutlined />
            <span>云账号</span>
          </Space>
        }
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => void loadData()}>
              刷新
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreateModal}>
              添加云账号
            </Button>
          </Space>
        }
      >
        <Table rowKey="id" loading={loading} columns={columns} dataSource={accounts} pagination={false} />
      </Card>

      <Modal
        title={editing ? `编辑云账号 · ${editing.name}` : '添加云账号'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={() => void form.submit()}
        confirmLoading={saving}
        okText="保存"
        width={580}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={handleSave} autoComplete="off">
          <Form.Item name="name" label="账号备注名" rules={[{ required: true, message: '请输入账号名称' }]}>
            <Input placeholder="例如：ph24 主力项目 / 阿里云生产环境" maxLength={64} />
          </Form.Item>

          <Form.Item name="providerType" label="云厂商" rules={[{ required: true }]}>
            <Select disabled={Boolean(editing)} options={PROVIDER_SELECT_OPTIONS} />
          </Form.Item>

          {providerWatched === 'ph24' ? (
            <>
              <Form.Item
                name="projectId"
                label={renderHelpLabel(
                  'Project ID',
                  '获取 Project ID',
                  <span>
                    登录{' '}
                    <Typography.Link href="https://ph24.io" target="_blank" rel="noopener noreferrer">
                      https://ph24.io
                    </Typography.Link>
                    ，左侧 Project → Settings → General → Project ID
                  </span>,
                )}
                rules={[{ required: true, message: '请输入 ph24 Project ID (如 prj_...)' }]}
              >
                <Input placeholder="prj_01J..." />
              </Form.Item>
              <Form.Item
                name="apiToken"
                label={renderHelpLabel(
                  'Project API Token',
                  '配置 API Token',
                  <span>
                    前往{' '}
                    <Typography.Link
                      href="https://ph24.io/cp/developers/tokens"
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      https://ph24.io/cp/developers/tokens
                    </Typography.Link>{' '}
                    创建或查看 API Token
                  </span>,
                )}
                rules={editing ? [] : [{ required: true, message: '请输入 API Token (ph24_...)' }]}
              >
                <Input.Password placeholder={editing ? '留空保持原 Token 不变' : 'ph24_...'} />
              </Form.Item>
            </>
          ) : providerWatched === 'gcp' ? (
            <>
              <Form.Item
                required={!editing}
                label={
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                    {renderHelpLabel(
                      'Service Account JSON',
                      '如何创建 Service Account JSON 密钥',
                      <Space orientation="vertical" size={4} style={{ fontSize: 13 }}>
                        <span>
                          1. 打开{' '}
                          <Typography.Link
                            href="https://console.cloud.google.com/iam-admin/serviceaccounts"
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            GCP Service Accounts 控制台
                          </Typography.Link>
                          ，顶部选择目标项目（Project）。
                        </span>
                        <span>2. 点击「+ Create service account」，填写名称后继续。</span>
                        <span>
                          3. 授予最小权限角色：
                          <Typography.Text code>Compute Instance Admin (v1)</Typography.Text> 与{' '}
                          <Typography.Text code>Compute Security Admin</Typography.Text>。
                        </span>
                        <span>4. 点进该服务账号 → Keys → Add key → Create new key → 选择 JSON 下载。</span>
                        <span>
                          5. 确保项目已启用{' '}
                          <Typography.Link
                            href="https://console.cloud.google.com/apis/library/compute.googleapis.com"
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            Compute Engine API
                          </Typography.Link>
                          。
                        </span>
                      </Space>,
                      420,
                    )}
                    <Upload
                      accept=".json,application/json"
                      showUploadList={false}
                      beforeUpload={handleGcpJsonFileUpload}
                    >
                      <Button size="small" icon={<UploadOutlined />}>
                        导入 JSON 文件
                      </Button>
                    </Upload>
                  </span>
                }
              >
                <Form.Item
                  name="serviceAccountJson"
                  noStyle
                  rules={editing ? [] : [{ required: true, message: '请粘贴或导入 Service Account JSON 密钥' }]}
                >
                  <Input.TextArea
                    rows={5}
                    placeholder={
                      editing
                        ? '留空保持原 Service Account 密钥不变'
                        : '{\n  "type": "service_account",\n  "project_id": "...",\n  "private_key": "-----BEGIN PRIVATE KEY-----...",\n  "client_email": "..."\n}'
                    }
                    onChange={(e) => tryAutofillGcpProjectId(e.target.value)}
                    style={{ fontFamily: 'monospace', fontSize: 12 }}
                  />
                </Form.Item>
              </Form.Item>
              <Form.Item
                name="projectId"
                label="GCP Project ID（可选）"
                extra="留空将自动从 Service Account JSON 中的 project_id 读取；跨项目授权时可手动指定。"
              >
                <Input placeholder="留空自动读取 JSON 中的 project_id" />
              </Form.Item>
            </>
          ) : (
            <>
              <Form.Item
                name="accessKeyId"
                label="AccessKey ID"
                rules={editing ? [] : [{ required: true, message: '请输入 AccessKey ID' }]}
              >
                <Input placeholder={editing ? '留空保持原 AccessKey 不变' : 'LTAI...'} />
              </Form.Item>
              <Form.Item
                name="accessKeySecret"
                label="AccessKey Secret"
                rules={editing ? [] : [{ required: true, message: '请输入 AccessKey Secret' }]}
              >
                <Input.Password placeholder={editing ? '留空保持原 Secret 不变' : 'AccessKey Secret'} />
              </Form.Item>
              <Form.Item
                label="同步地域（Regions）"
                required
                extra={
                  <Button
                    type="link"
                    size="small"
                    loading={loadingRegions}
                    onClick={() => void handleFetchAliyunRegions()}
                    style={{ paddingInline: 0 }}
                  >
                    从阿里云动态拉取可用地域列表
                  </Button>
                }
              >
                <Form.Item
                  name="regions"
                  noStyle
                  rules={[{ required: true, message: '请至少选择一个地域' }]}
                >
                  <Select
                    mode="multiple"
                    placeholder="选择需要纳管的阿里云地域"
                    options={regionOptions.map((r) => ({
                      label: `${r.localName} (${r.regionId})`,
                      value: r.regionId,
                    }))}
                  />
                </Form.Item>
              </Form.Item>
            </>
          )}

          {(providerWatched === 'ph24' || providerWatched === 'gcp') && (
            <Form.Item name="proxyId" label="API 访问代理（可选）">
              <Select
                allowClear
                placeholder="直连（不使用代理）"
                options={proxies
                  .filter((p) => p.enabled)
                  .map((p) => ({
                    label: `${p.name} (${p.type}://${p.host}:${p.port})`,
                    value: p.id,
                  }))}
              />
            </Form.Item>
          )}

          <Form.Item name="enabled" label="启用账号" valuePropName="checked">
            <Switch />
          </Form.Item>

          <Space orientation="vertical" size="small" style={{ width: '100%' }}>
            <Button icon={<ApiOutlined />} loading={testingDraft} onClick={() => void handleTestDraft()} block>
              测试凭证连通性
            </Button>
            {draftResult && (
              <Alert type={draftResult.valid ? 'success' : 'error'} showIcon title={draftResult.message} />
            )}
          </Space>
        </Form>
      </Modal>
    </Space>
  );
};

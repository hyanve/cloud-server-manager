import React, { useCallback, useEffect, useState } from 'react';
import {
  ApiOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  DeleteOutlined,
  EditOutlined,
  GlobalOutlined,
  LockOutlined,
  PlusOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
  UploadOutlined,
} from '@ant-design/icons';
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Checkbox,
  Col,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  Upload,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import { IpWithFlag } from '../components/IpWithFlag';
import { VisitorIpPills } from '../components/VisitorIpPills';
import { useVisitorIps } from '../hooks/useVisitorIps';
import type { GeoIpDbStatus, ProxyProfile, ProxySavePayload, ProxyTestResult, ProxyType } from '../types/api';
import { formatTimestamp } from '../utils/format';

const PROXY_TYPE_OPTIONS: Array<{ label: string; value: ProxyType }> = [
  { label: 'SOCKS5h', value: 'socks5h' },
  { label: 'HTTP', value: 'http' },
  { label: 'HTTPS', value: 'https' },
];

export const ProxiesPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const { ips: visitorIps, detecting: detectingVisitorIps, detect: detectVisitorIps } = useVisitorIps(true);

  const [proxies, setProxies] = useState<ProxyProfile[]>([]);
  const [geoStatus, setGeoStatus] = useState<GeoIpDbStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [uploadingMmdb, setUploadingMmdb] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ProxyProfile | null>(null);
  const [saving, setSaving] = useState(false);
  const [testingDraft, setTestingDraft] = useState(false);
  const [draftTestResult, setDraftTestResult] = useState<ProxyTestResult | null>(null);
  const [customTestUrl, setCustomTestUrl] = useState('');
  const [form] = Form.useForm<ProxySavePayload>();

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [proxyList, dbStatus] = await Promise.all([api.proxies.list(), api.network.getGeoIpStatus()]);
      setProxies(proxyList);
      setGeoStatus(dbStatus);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const openCreateModal = () => {
    setEditing(null);
    setDraftTestResult(null);
    setCustomTestUrl('');
    form.resetFields();
    form.setFieldsValue({
      type: 'socks5h',
      port: 7890,
      enabled: true,
      clearAuth: false,
    });
    setModalOpen(true);
  };

  const openEditModal = (record: ProxyProfile) => {
    setEditing(record);
    setDraftTestResult(null);
    setCustomTestUrl('');
    form.resetFields();
    form.setFieldsValue({
      name: record.name,
      type: record.type,
      host: record.host,
      port: record.port,
      username: record.username ?? '',
      password: '',
      clearAuth: false,
      enabled: record.enabled,
    });
    setModalOpen(true);
  };

  const handleSave = async (values: ProxySavePayload) => {
    setSaving(true);
    try {
      if (editing) {
        await api.proxies.update(editing.id, values);
        message.success('代理配置已更新');
      } else {
        await api.proxies.create(values);
        message.success('代理节点已添加');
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
    try {
      const values = await form.validateFields(['type', 'host', 'port']);
      const allValues = form.getFieldsValue();
      setTestingDraft(true);
      setDraftTestResult(null);
      const res = await api.proxies.testDraft({
        proxyId: editing?.id,
        type: values.type,
        host: values.host,
        port: values.port,
        username: allValues.username,
        password: allValues.password,
        clearAuth: allValues.clearAuth,
        testUrl: customTestUrl.trim() || undefined,
      });
      setDraftTestResult(res);
    } catch (err) {
      if (err instanceof ApiError) {
        message.error(err.message);
      }
    } finally {
      setTestingDraft(false);
    }
  };

  const handleTestSaved = async (record: ProxyProfile) => {
    setTestingId(record.id);
    try {
      const res = await api.proxies.test(record.id);
      if (res.reachable) {
        message.success(`${record.name} 连通成功 (${res.latencyMs}ms)`);
      } else {
        message.warning(`${record.name} 探测失败: ${res.errorMessage ?? '不可达'}`);
      }
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '测速失败');
    } finally {
      setTestingId(null);
    }
  };

  const handleToggle = async (record: ProxyProfile, enabled: boolean) => {
    try {
      await api.proxies.toggle(record.id, enabled);
      message.success(enabled ? '代理已启用' : '代理已停用');
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '状态切换失败');
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.proxies.delete(id);
      message.success('代理节点已删除');
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '删除失败');
    }
  };

  const handleUploadMmdb = async (file: File) => {
    setUploadingMmdb(true);
    try {
      const status = await api.network.uploadGeoIpMmdb(file);
      setGeoStatus(status);
      message.success(`离线 GeoIP 数据库已热更新 (${status.databaseType ?? 'mmdb'})`);
      void detectVisitorIps();
      await loadData();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '上传 .mmdb 文件失败');
    } finally {
      setUploadingMmdb(false);
    }
    return false;
  };

  const columns: ColumnsType<ProxyProfile> = [
    {
      title: '节点名称',
      dataIndex: 'name',
      render: (val: string, record) => (
        <Space>
          <span style={{ fontWeight: 500 }}>{val}</span>
          {record.hasAuth && (
            <Tooltip title={`已加密存储账密 (${record.username ?? '-'})`}>
              <Tag icon={<LockOutlined />} variant="filled">
                认证
              </Tag>
            </Tooltip>
          )}
        </Space>
      ),
    },
    {
      title: '协议',
      dataIndex: 'type',
      width: 110,
      render: (val: ProxyType) => (
        <Tag color={val === 'socks5h' ? 'purple' : 'blue'} variant="filled">
          {val.toUpperCase()}
        </Tag>
      ),
    },
    {
      title: '代理地址',
      width: 210,
      render: (_, record) => (
        <Typography.Text code>{`${record.host}:${record.port}`}</Typography.Text>
      ),
    },
    {
      title: '最近测速 / 出口 IP',
      render: (_, record) => {
        if (!record.lastTestStatus) {
          return <Typography.Text type="secondary">尚未测速</Typography.Text>;
        }
        if (record.lastTestStatus === 'FAILED') {
          return (
            <Tooltip title={record.lastTestError}>
              <Tag icon={<CloseCircleOutlined />} color="error">
                不可达
              </Tag>
            </Tooltip>
          );
        }
        return (
          <Space size="small" wrap>
            <Tag icon={<CheckCircleOutlined />} color="success">
              {record.lastTestLatencyMs} ms
            </Tag>
            <IpWithFlag ip={record.lastExitIp} countryCode={record.lastExitCountry} copyable />
          </Space>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      width: 90,
      render: (enabled: boolean, record) => (
        <Switch checked={enabled} size="small" onChange={(next) => void handleToggle(record, next)} />
      ),
    },
    {
      title: '操作',
      width: 210,
      render: (_, record) => (
        <Space>
          <Button
            size="small"
            icon={<ThunderboltOutlined />}
            loading={testingId === record.id}
            onClick={() => void handleTestSaved(record)}
          >
            测速
          </Button>
          <Button size="small" icon={<EditOutlined />} onClick={() => openEditModal(record)} />
          <Popconfirm
            title="确认删除该代理节点？"
            onConfirm={() => void handleDelete(record.id)}
          >
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const clearAuthWatched = Form.useWatch('clearAuth', form);

  return (
    <Space orientation="vertical" size="large" style={{ width: '100%' }}>
      <Card
        title={
          <Space>
            <GlobalOutlined />
            <span>代理节点</span>
          </Space>
        }
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => void loadData()}>
              刷新
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreateModal}>
              新增代理
            </Button>
          </Space>
        }
      >
        <Table rowKey="id" loading={loading} columns={columns} dataSource={proxies} pagination={false} />
      </Card>

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={12}>
          <Card
            title={
              <Space>
                <ApiOutlined />
                <span>本机出口 IP</span>
              </Space>
            }
          >
            <VisitorIpPills
              ips={visitorIps}
              detecting={detectingVisitorIps}
              onRefresh={() => void detectVisitorIps()}
              cidrSuffix={false}
            />
          </Card>
        </Col>

        <Col xs={24} lg={12}>
          <Card
            title="离线 GeoIP 数据库 (.mmdb)"
            extra={
              <Upload
                accept=".mmdb"
                showUploadList={false}
                beforeUpload={(file) => void handleUploadMmdb(file)}
              >
                <Button icon={<UploadOutlined />} loading={uploadingMmdb}>
                  上传 / 更新 .mmdb
                </Button>
              </Upload>
            }
          >
            <Descriptions size="small" column={1}>
              <Descriptions.Item label="加载状态">
                {geoStatus?.loaded ? <Tag color="success">已加载</Tag> : <Tag color="warning">未加载</Tag>}
              </Descriptions.Item>
              <Descriptions.Item label="数据库类型">
                {geoStatus?.databaseType ?? '-'}
              </Descriptions.Item>
              <Descriptions.Item label="构建时间">
                {geoStatus?.buildEpochMillis ? formatTimestamp(geoStatus.buildEpochMillis) : '-'}
              </Descriptions.Item>
              <Descriptions.Item label="文件大小 / 来源">
                {geoStatus?.loaded
                  ? `${((geoStatus.fileSizeBytes ?? 0) / 1024 / 1024).toFixed(2)} MB (${geoStatus.source})`
                  : '未检测到 .mmdb，内网地址将标记为 LOCAL'}
              </Descriptions.Item>
            </Descriptions>
          </Card>
        </Col>
      </Row>

      <Modal
        title={editing ? `编辑代理节点 · ${editing.name}` : '新增代理节点'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={() => void form.submit()}
        confirmLoading={saving}
        okText="保存"
        width={560}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" onFinish={handleSave} autoComplete="off">
          <Form.Item name="name" label="节点名称" rules={[{ required: true, message: '请输入节点名称' }]}>
            <Input placeholder="例如：香港自建 SOCKS5 / Clash 本地代理" maxLength={64} />
          </Form.Item>

          <Row gutter={12}>
            <Col span={10}>
              <Form.Item name="type" label="代理协议" rules={[{ required: true }]}>
                <Select options={PROXY_TYPE_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={9}>
              <Form.Item name="host" label="主机 / IP" rules={[{ required: true, message: '请输入主机地址' }]}>
                <Input placeholder="127.0.0.1 或 proxy.example.com" />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item name="port" label="端口" rules={[{ required: true, message: '端口必填' }]}>
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="username" label="用户名（可选）">
                <Input disabled={Boolean(clearAuthWatched)} placeholder="无认证留空" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="password" label="密码（可选）">
                <Input.Password
                  disabled={Boolean(clearAuthWatched)}
                  placeholder={editing?.hasAuth ? '留空保持原密码不变' : '无认证留空'}
                />
              </Form.Item>
            </Col>
          </Row>

          {editing?.hasAuth && (
            <Form.Item name="clearAuth" valuePropName="checked" style={{ marginBottom: 12 }}>
              <Checkbox>清除已保存的代理认证信息</Checkbox>
            </Form.Item>
          )}

          <Card size="small" style={{ marginTop: 8 }} title="保存前连通性预检">
            <Space orientation="vertical" size="small" style={{ width: '100%' }}>
              <Space.Compact style={{ width: '100%' }}>
                <Input
                  value={customTestUrl}
                  onChange={(e) => setCustomTestUrl(e.target.value)}
                  placeholder="可选自定义测速 URL（默认 api.ipify.org）"
                />
                <Button icon={<ThunderboltOutlined />} loading={testingDraft} onClick={() => void handleTestDraft()}>
                  测试连通性
                </Button>
              </Space.Compact>

              {draftTestResult && (
                <Alert
                  type={draftTestResult.reachable ? 'success' : 'error'}
                  showIcon
                  title={
                    draftTestResult.reachable
                      ? `连通成功 · 延迟 ${draftTestResult.latencyMs} ms`
                      : `连通失败 · ${draftTestResult.errorMessage ?? '不可达'}`
                  }
                  description={
                    draftTestResult.exitIp ? (
                      <Space>
                        <span>出口 IP：</span>
                        <IpWithFlag
                          ip={draftTestResult.exitIp}
                          countryCode={draftTestResult.exitCountryCode}
                          countryName={draftTestResult.exitCountryName}
                        />
                      </Space>
                    ) : null
                  }
                />
              )}
            </Space>
          </Card>
        </Form>
      </Modal>
    </Space>
  );
};

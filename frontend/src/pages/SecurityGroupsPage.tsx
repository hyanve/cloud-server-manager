import React, { useCallback, useEffect, useState } from 'react';
import {
  AppstoreAddOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SyncOutlined,
} from '@ant-design/icons';
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import { IpWithFlag } from '../components/IpWithFlag';
import { VisitorIpPills } from '../components/VisitorIpPills';
import { useVisitorIps } from '../hooks/useVisitorIps';
import type {
  AddRuleCommand,
  CloudAccount,
  ProviderType,
  RulePreset,
  SecurityGroupDetail,
  SecurityGroupRule,
  SecurityGroupSummary,
} from '../types/api';
import { formatTimestamp } from '../utils/format';

function kindLabel(kind: SecurityGroupSummary['resourceKind']): string {
  if (kind === 'aliyun_sg') return '阿里云安全组';
  if (kind === 'ph24_vps_fw') return 'ph24 VPS 防火墙';
  return 'ph24 Cloud 防火墙';
}

export const SecurityGroupsPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const { ips: visitorIps, detecting: detectingVisitorIps, detect: detectVisitorIps } = useVisitorIps(true);

  const [groups, setGroups] = useState<SecurityGroupSummary[]>([]);
  const [accounts, setAccounts] = useState<CloudAccount[]>([]);
  const [presets, setPresets] = useState<RulePreset[]>([]);
  const [loading, setLoading] = useState(true);

  const [accountId, setAccountId] = useState<string | undefined>(() => searchParams.get('accountId') || undefined);
  const [providerType, setProviderType] = useState<ProviderType | undefined>();
  const [serverId, setServerId] = useState<string | undefined>(() => searchParams.get('serverId') || undefined);
  const [q, setQ] = useState('');

  // Rule management drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [activeGroup, setActiveGroup] = useState<SecurityGroupDetail | null>(null);
  const [directionTab, setDirectionTab] = useState<'all' | 'inbound' | 'outbound'>('all');
  const [warnings, setWarnings] = useState<string[]>([]);

  // Add rule modal
  const [addRuleOpen, setAddRuleOpen] = useState(false);
  const [addingRules, setAddingRules] = useState(false);
  const [cidrList, setCidrList] = useState<string[]>(['0.0.0.0/0']);
  const [cidrInput, setCidrInput] = useState('');
  const [addRuleForm] = Form.useForm<{
    direction: 'inbound' | 'outbound';
    action: 'allow' | 'drop';
    protocol: string;
    portRange: string;
    priority?: number;
    description?: string;
  }>();

  // Edit rule modal
  const [editingRule, setEditingRule] = useState<SecurityGroupRule | null>(null);
  const [savingRule, setSavingRule] = useState(false);
  const [editRuleForm] = Form.useForm<AddRuleCommand>();

  // Apply preset modal
  const [applyPresetOpen, setApplyPresetOpen] = useState(false);
  const [selectedPresetId, setSelectedPresetId] = useState<string | undefined>();
  const [overrideCidrs, setOverrideCidrs] = useState<string[]>([]);
  const [applyingPreset, setApplyingPreset] = useState(false);

  // Rule Preset editor modal
  const [presetModalOpen, setPresetModalOpen] = useState(false);
  const [editingPreset, setEditingPreset] = useState<RulePreset | null>(null);
  const [savingPreset, setSavingPreset] = useState(false);
  const [presetForm] = Form.useForm<{
    name: string;
    description?: string;
    rules: AddRuleCommand[];
  }>();

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [sgList, accList, presetList] = await Promise.all([
        api.securityGroups.list({ accountId, providerType, serverId, q: q.trim() || undefined }),
        api.accounts.list(),
        api.rulePresets.list(),
      ]);
      setGroups(sgList);
      setAccounts(accList);
      setPresets(presetList);
    } finally {
      setLoading(false);
    }
  }, [accountId, providerType, serverId, q]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openGroupDrawer = async (id: string) => {
    setDrawerOpen(true);
    setDetailLoading(true);
    setWarnings([]);
    try {
      const detail = await api.securityGroups.detail(id);
      setActiveGroup(detail);
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '加载规则失败');
      setDrawerOpen(false);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleRefreshGroup = async () => {
    if (!activeGroup) return;
    setDetailLoading(true);
    try {
      const detail = await api.securityGroups.refresh(activeGroup.id);
      setActiveGroup(detail);
      message.success('安全组规则已刷新');
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '刷新失败');
    } finally {
      setDetailLoading(false);
    }
  };

  const openAddRuleModal = () => {
    addRuleForm.resetFields();
    addRuleForm.setFieldsValue({
      direction: 'inbound',
      action: 'allow',
      protocol: 'tcp',
      portRange: '22',
      priority: 1,
      description: '',
    });
    setCidrList([]);
    setCidrInput('');
    setAddRuleOpen(true);
  };

  const appendCidr = (raw: string) => {
    const clean = raw.trim();
    if (!clean) return;
    setCidrList((prev) => (prev.includes(clean) ? prev : [...prev, clean]));
  };

  const handleAddRulesSubmit = async (values: {
    direction: 'inbound' | 'outbound';
    action: 'allow' | 'drop';
    protocol: string;
    portRange: string;
    priority?: number;
    description?: string;
  }) => {
    if (!activeGroup) return;
    const finalCidrs = [...cidrList];
    if (cidrInput.trim() && !finalCidrs.includes(cidrInput.trim())) {
      finalCidrs.push(cidrInput.trim());
    }
    if (finalCidrs.length === 0) {
      finalCidrs.push('0.0.0.0/0');
    }

    const commands: AddRuleCommand[] = finalCidrs.map((cidr) => ({
      direction: values.direction,
      action: values.action,
      protocol: values.protocol,
      portRange: values.portRange || 'all',
      cidr,
      priority: values.priority,
      description: values.description,
    }));

    setAddingRules(true);
    try {
      const res = await api.securityGroups.addRules(activeGroup.id, commands);
      setActiveGroup(res.group);
      setWarnings(res.warnings);
      setAddRuleOpen(false);
      message.success(`成功添加 ${commands.length} 条规则`);
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '添加规则失败');
    } finally {
      setAddingRules(false);
    }
  };

  const handleDeleteRule = async (rule: SecurityGroupRule) => {
    if (!activeGroup) return;
    setDetailLoading(true);
    try {
      const res = await api.securityGroups.deleteRule(activeGroup.id, rule.direction, rule.ruleId);
      setActiveGroup(res.group);
      setWarnings(res.warnings);
      message.success('规则已删除');
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '删除规则失败');
    } finally {
      setDetailLoading(false);
    }
  };

  const openEditRuleModal = (rule: SecurityGroupRule) => {
    setEditingRule(rule);
    editRuleForm.resetFields();
    editRuleForm.setFieldsValue({
      direction: rule.direction,
      action: rule.action,
      protocol: rule.protocol.toLowerCase(),
      portRange: rule.portRange || 'all',
      cidr: rule.cidr || (rule.ipVersion === 'ipv6' ? '::/0' : '0.0.0.0/0'),
      priority: rule.priority ?? 1,
      description: rule.description ?? '',
    });
  };

  const handleEditRuleSubmit = async (values: AddRuleCommand) => {
    if (!activeGroup || !editingRule) return;
    setSavingRule(true);
    try {
      const res = await api.securityGroups.updateRule(activeGroup.id, editingRule.ruleId, {
        direction: editingRule.direction,
        action: values.action,
        protocol: values.protocol,
        portRange: values.portRange || 'all',
        cidr: values.cidr?.trim() || '0.0.0.0/0',
        priority: values.priority,
        description: values.description,
      });
      setActiveGroup(res.group);
      setWarnings(res.warnings);
      setEditingRule(null);
      message.success('规则已更新');
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '更新规则失败');
    } finally {
      setSavingRule(false);
    }
  };

  const selectedPreset = presets.find((p) => p.id === selectedPresetId);

  const buildPresetCommands = (): AddRuleCommand[] => {
    if (!selectedPreset) return [];
    if (overrideCidrs.length === 0) {
      return selectedPreset.rules;
    }
    const expanded: AddRuleCommand[] = [];
    for (const rule of selectedPreset.rules) {
      for (const cidr of overrideCidrs) {
        expanded.push({ ...rule, cidr });
      }
    }
    return expanded;
  };

  const handleApplyPreset = async () => {
    if (!activeGroup || !selectedPreset) return;
    const commands = buildPresetCommands();
    setApplyingPreset(true);
    try {
      const res = await api.securityGroups.addRules(activeGroup.id, commands);
      setActiveGroup(res.group);
      setWarnings(res.warnings);
      setApplyPresetOpen(false);
      message.success(`已应用预设「${selectedPreset.name}」（共 ${commands.length} 条规则）`);
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '应用预设失败');
    } finally {
      setApplyingPreset(false);
    }
  };

  const openCreatePresetModal = () => {
    setEditingPreset(null);
    presetForm.resetFields();
    presetForm.setFieldsValue({
      name: '',
      description: '',
      rules: [
        {
          direction: 'inbound',
          action: 'allow',
          protocol: 'tcp',
          portRange: '22',
          cidr: '0.0.0.0/0',
          priority: 1,
          description: '',
        },
      ],
    });
    setPresetModalOpen(true);
  };

  const openEditPresetModal = (preset: RulePreset) => {
    setEditingPreset(preset);
    presetForm.resetFields();
    presetForm.setFieldsValue({
      name: preset.name,
      description: preset.description,
      rules: preset.rules,
    });
    setPresetModalOpen(true);
  };

  const handleSavePreset = async (values: { name: string; description?: string; rules: AddRuleCommand[] }) => {
    setSavingPreset(true);
    try {
      if (editingPreset) {
        await api.rulePresets.update(editingPreset.id, values);
        message.success('预设已更新');
      } else {
        await api.rulePresets.create(values);
        message.success('预设已创建');
      }
      setPresetModalOpen(false);
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '保存预设失败');
    } finally {
      setSavingPreset(false);
    }
  };

  const handleDeletePreset = async (id: string) => {
    try {
      await api.rulePresets.delete(id);
      message.success('预设已删除');
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '删除失败');
    }
  };

  const sgColumns: ColumnsType<SecurityGroupSummary> = [
    {
      title: '名称 / ID',
      render: (_, record) => (
        <Space orientation="vertical" size={0}>
          <span style={{ fontWeight: 500 }}>{record.name}</span>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {record.remoteId} · {record.accountName}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '类型 / 地域',
      width: 200,
      render: (_, record) => (
        <Space orientation="vertical" size={2}>
          <Tag color={record.providerType === 'ph24' ? 'purple' : 'orange'} variant="filled">
            {kindLabel(record.resourceKind)}
          </Tag>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {record.region ?? '-'}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '规则数',
      dataIndex: 'rulesCount',
      width: 100,
      render: (v: number) => <Tag color="blue">{v} 条</Tag>,
    },
    {
      title: '绑定实例',
      width: 110,
      render: (_, record) => <Tag>{record.boundServerIds.length} 台</Tag>,
    },
    {
      title: '同步时间',
      dataIndex: 'syncedAt',
      width: 170,
      render: (v: number) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatTimestamp(v)}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      width: 160,
      render: (_, record) => (
        <Space>
          <Button type="primary" size="small" onClick={() => void openGroupDrawer(record.id)}>
            管理规则
          </Button>
          <Button
            size="small"
            icon={<SyncOutlined />}
            onClick={() =>
              void api.securityGroups.refresh(record.id).then(() => {
                message.success('已刷新');
                return loadAll();
              })
            }
          />
        </Space>
      ),
    },
  ];

  const ruleColumns: ColumnsType<SecurityGroupRule> = [
    {
      title: '方向',
      dataIndex: 'direction',
      width: 90,
      render: (val: string) => (
        <Tag color={val === 'inbound' ? 'blue' : 'cyan'} variant="filled">
          {val === 'inbound' ? '入站' : '出站'}
        </Tag>
      ),
    },
    {
      title: '策略',
      dataIndex: 'action',
      width: 85,
      render: (val: string) => (
        <Tag color={val === 'allow' ? 'success' : 'error'} variant="filled">
          {val.toUpperCase()}
        </Tag>
      ),
    },
    {
      title: '协议 / 端口',
      width: 130,
      render: (_, record) => (
        <Typography.Text code>
          {`${record.protocol.toUpperCase()}/${record.portRange}`}
        </Typography.Text>
      ),
    },
    {
      title: '源 / 目的 CIDR',
      render: (_, record) => {
        if (record.remoteGroup) {
          return <Tag color="purple">源组: {record.remoteGroup}</Tag>;
        }
        const cidr = record.cidr || 'any';
        if (cidr === 'any' || cidr === '0.0.0.0/0' || cidr === '::/0') {
          return <Tag>{cidr}</Tag>;
        }
        return <IpWithFlag ip={cidr} countryCode={record.countryCode} countryName={record.countryName} copyable />;
      },
    },
    {
      title: '优先级',
      dataIndex: 'priority',
      width: 80,
      render: (v: number | null) => v ?? '-',
    },
    {
      title: '备注',
      dataIndex: 'description',
      render: (v: string | null) => v || '-',
    },
    {
      title: '操作',
      width: 110,
      render: (_, record) => (
        <Space size={4}>
          <Button
            size="small"
            icon={<EditOutlined />}
            disabled={Boolean(record.remoteGroup)}
            title={record.remoteGroup ? '暂不支持编辑源安全组规则' : '编辑规则'}
            onClick={() => openEditRuleModal(record)}
          />
          <Popconfirm title="确认删除该规则？" onConfirm={() => void handleDeleteRule(record)}>
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const presetColumns: ColumnsType<RulePreset> = [
    {
      title: '预设名称',
      dataIndex: 'name',
      render: (val: string, record) => (
        <Space>
          <span style={{ fontWeight: 500 }}>{val}</span>
          {record.builtin && <Tag color="blue">内置</Tag>}
        </Space>
      ),
    },
    { title: '说明', dataIndex: 'description' },
    {
      title: '包含规则',
      render: (_, record) => (
        <Space wrap size={4}>
          {record.rules.map((r, idx) => (
            <Tag key={idx} variant="filled">
              {`${r.direction === 'inbound' ? '入' : '出'} ${r.protocol.toUpperCase()}/${r.portRange} (${r.cidr})`}
            </Tag>
          ))}
        </Space>
      ),
    },
    {
      title: '操作',
      width: 120,
      render: (_, record) =>
        record.builtin ? (
          <Typography.Text type="secondary">只读</Typography.Text>
        ) : (
          <Space>
            <Button size="small" icon={<EditOutlined />} onClick={() => openEditPresetModal(record)} />
            <Popconfirm title="确认删除该预设？" onConfirm={() => void handleDeletePreset(record.id)}>
              <Button size="small" danger icon={<DeleteOutlined />} />
            </Popconfirm>
          </Space>
        ),
    },
  ];

  const filteredRules = (activeGroup?.rules ?? []).filter(
    (r) => directionTab === 'all' || r.direction === directionTab,
  );

  return (
    <Space orientation="vertical" size="large" style={{ width: '100%' }}>
      <Card>
        <Tabs
          items={[
            {
              key: 'groups',
              label: (
                <span>
                  <SafetyCertificateOutlined /> 安全组 / 防火墙
                </span>
              ),
              children: (
                <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                  <Space wrap>
                    <Select
                      allowClear
                      style={{ width: 170 }}
                      placeholder="全部云账号"
                      value={accountId}
                      onChange={(val) => {
                        setAccountId(val);
                        if (!val) setSearchParams({});
                      }}
                      options={accounts.map((a) => ({ label: a.name, value: a.id }))}
                    />
                    <Select
                      allowClear
                      style={{ width: 130 }}
                      placeholder="全部厂商"
                      value={providerType}
                      onChange={(v: ProviderType | undefined) => setProviderType(v)}
                      options={[
                        { label: 'ph24.io', value: 'ph24' },
                        { label: '阿里云 ECS', value: 'aliyun_ecs' },
                      ]}
                    />
                    {serverId && (
                      <Tag
                        closable
                        color="processing"
                        onClose={() => {
                          setServerId(undefined);
                          setSearchParams({});
                        }}
                      >
                        筛选实例: {serverId}
                      </Tag>
                    )}
                    <Input.Search
                      allowClear
                      style={{ width: 220 }}
                      placeholder="搜索安全组名称 / ID"
                      value={q}
                      onChange={(e) => setQ(e.target.value)}
                      onSearch={() => void loadAll()}
                    />
                    <Button icon={<ReloadOutlined />} onClick={() => void loadAll()}>
                      刷新列表
                    </Button>
                  </Space>

                  <Table
                    rowKey="id"
                    loading={loading}
                    columns={sgColumns}
                    dataSource={groups}
                    pagination={{ pageSize: 20 }}
                  />
                </Space>
              ),
            },
            {
              key: 'presets',
              label: (
                <span>
                  <AppstoreAddOutlined /> 规则预设
                </span>
              ),
              children: (
                <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                  <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <Button type="primary" icon={<PlusOutlined />} onClick={openCreatePresetModal}>
                      新建预设
                    </Button>
                  </div>
                  <Table
                    rowKey="id"
                    loading={loading}
                    columns={presetColumns}
                    dataSource={presets}
                    pagination={false}
                  />
                </Space>
              ),
            },
          ]}
        />
      </Card>

      <Drawer
        title={
          activeGroup ? (
            <Space>
              <span>{activeGroup.name}</span>
              <Tag color={activeGroup.providerType === 'ph24' ? 'purple' : 'orange'}>
                {kindLabel(activeGroup.resourceKind)}
              </Tag>
            </Space>
          ) : (
            '安全组规则'
          )
        }
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        size="large"
        extra={
          <Space>
            <Button icon={<SyncOutlined />} loading={detailLoading} onClick={() => void handleRefreshGroup()}>
              刷新
            </Button>
            <Button
              icon={<AppstoreAddOutlined />}
              onClick={() => {
                setSelectedPresetId(presets[0]?.id);
                setOverrideCidrs([]);
                setApplyPresetOpen(true);
              }}
            >
              应用 Preset
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openAddRuleModal}>
              添加规则
            </Button>
          </Space>
        }
      >
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          {warnings.length > 0 && (
            <Alert type="warning" showIcon title="防火墙锁定提醒" description={warnings.join('；')} />
          )}

          {activeGroup && (
            <Space wrap>
              <Typography.Text type="secondary">ID: {activeGroup.remoteId}</Typography.Text>
              {activeGroup.defaultInboundPolicy && (
                <Tag>默认入站: {activeGroup.defaultInboundPolicy.toUpperCase()}</Tag>
              )}
              {activeGroup.defaultOutboundPolicy && (
                <Tag>默认出站: {activeGroup.defaultOutboundPolicy.toUpperCase()}</Tag>
              )}
            </Space>
          )}

          <Tabs
            activeKey={directionTab}
            onChange={(k) => setDirectionTab(k as 'all' | 'inbound' | 'outbound')}
            items={[
              { key: 'all', label: `全部规则 (${activeGroup?.rules.length ?? 0})` },
              {
                key: 'inbound',
                label: `入站 (${activeGroup?.rules.filter((r) => r.direction === 'inbound').length ?? 0})`,
              },
              {
                key: 'outbound',
                label: `出站 (${activeGroup?.rules.filter((r) => r.direction === 'outbound').length ?? 0})`,
              },
            ]}
          />

          <Table
            rowKey="ruleId"
            loading={detailLoading}
            columns={ruleColumns}
            dataSource={filteredRules}
            pagination={false}
            size="small"
          />
        </Space>
      </Drawer>

      <Modal
        title="添加安全组 / 防火墙规则"
        open={addRuleOpen}
        onCancel={() => setAddRuleOpen(false)}
        onOk={() => void addRuleForm.submit()}
        confirmLoading={addingRules}
        okText="提交到云端"
        width={620}
        destroyOnHidden
      >
        <Form form={addRuleForm} layout="vertical" onFinish={handleAddRulesSubmit}>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="direction" label="方向" rules={[{ required: true }]}>
                <Select
                  options={[
                    { label: '入站 (Inbound)', value: 'inbound' },
                    { label: '出站 (Outbound)', value: 'outbound' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="action" label="动作" rules={[{ required: true }]}>
                <Select
                  disabled={activeGroup?.resourceKind === 'ph24_cloud_fw'}
                  options={[
                    { label: '允许 (Allow)', value: 'allow' },
                    { label: '拒绝 (Drop)', value: 'drop' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="protocol" label="协议" rules={[{ required: true }]}>
                <Select
                  options={[
                    { label: 'TCP', value: 'tcp' },
                    { label: 'UDP', value: 'udp' },
                    { label: 'ICMP', value: 'icmp' },
                    { label: 'ICMPv6', value: 'icmpv6' },
                    { label: 'ALL', value: 'all' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="portRange" label="端口 / 范围（如 22、8000-8100 或 all）">
                <Input placeholder="22 或 8000-8100" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="priority" label="优先级 (1-100)">
                <InputNumber min={1} max={100} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="description" label="备注">
                <Input placeholder="SSH / Web" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item label="源 / 目的 IP 或 CIDR（支持同时添加多个 IP）">
            <Space orientation="vertical" size="small" style={{ width: '100%' }}>
              <Space.Compact style={{ width: '100%' }}>
                <Input
                  value={cidrInput}
                  onChange={(e) => setCidrInput(e.target.value)}
                  onPressEnter={(e) => {
                    e.preventDefault();
                    appendCidr(cidrInput);
                    setCidrInput('');
                  }}
                  placeholder="输入 CIDR（如 0.0.0.0/0 或 1.2.3.4/32），回车添加"
                />
                <Button
                  onClick={() => {
                    appendCidr(cidrInput);
                    setCidrInput('');
                  }}
                >
                  添加 CIDR
                </Button>
              </Space.Compact>

              {cidrList.length > 0 && (
                <Space wrap>
                  {cidrList.map((c) => (
                    <Tag
                      key={c}
                      closable
                      color="blue"
                      onClose={() => setCidrList((prev) => prev.filter((x) => x !== c))}
                    >
                      {c}
                    </Tag>
                  ))}
                </Space>
              )}

              <Card size="small" title="快速填入我当前的出口 IP">
                <VisitorIpPills
                  ips={visitorIps}
                  detecting={detectingVisitorIps}
                  onRefresh={() => void detectVisitorIps()}
                  onSelectIp={(cidr) => appendCidr(cidr)}
                  onSelectAll={(cidrs) => cidrs.forEach(appendCidr)}
                />
              </Card>
            </Space>
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="编辑安全组 / 防火墙规则"
        open={Boolean(editingRule)}
        onCancel={() => setEditingRule(null)}
        onOk={() => void editRuleForm.submit()}
        confirmLoading={savingRule}
        okText="保存修改"
        width={600}
        destroyOnHidden
      >
        <Form form={editRuleForm} layout="vertical" onFinish={handleEditRuleSubmit}>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name="direction" label="方向" rules={[{ required: true }]}>
                <Select
                  disabled
                  options={[
                    { label: '入站 (Inbound)', value: 'inbound' },
                    { label: '出站 (Outbound)', value: 'outbound' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="action" label="动作" rules={[{ required: true }]}>
                <Select
                  disabled={activeGroup?.resourceKind === 'ph24_cloud_fw'}
                  options={[
                    { label: '允许 (Allow)', value: 'allow' },
                    { label: '拒绝 (Drop)', value: 'drop' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name="protocol" label="协议" rules={[{ required: true }]}>
                <Select
                  options={[
                    { label: 'TCP', value: 'tcp' },
                    { label: 'UDP', value: 'udp' },
                    { label: 'ICMP', value: 'icmp' },
                    { label: 'ICMPv6', value: 'icmpv6' },
                    { label: 'ALL', value: 'all' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="portRange" label="端口 / 范围（如 22、8000-8100 或 all）">
                <Input placeholder="22 或 8000-8100" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="priority" label="优先级 (1-100)">
                <InputNumber min={1} max={100} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="description" label="备注">
                <Input placeholder="SSH / Web" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="cidr" label="源 / 目的 IP 或 CIDR" rules={[{ required: true, message: '请输入 CIDR 或 any' }]}>
            <Input placeholder="例如 0.0.0.0/0 或 1.2.3.4/32" />
          </Form.Item>

          <Card size="small" title="快速替换为当前出口 IP">
            <VisitorIpPills
              ips={visitorIps}
              detecting={detectingVisitorIps}
              onRefresh={() => void detectVisitorIps()}
              onSelectIp={(cidr) => editRuleForm.setFieldValue('cidr', cidr)}
            />
          </Card>
        </Form>
      </Modal>

      <Modal
        title="应用规则预设 (Rule Preset)"
        open={applyPresetOpen}
        onCancel={() => setApplyPresetOpen(false)}
        onOk={() => void handleApplyPreset()}
        confirmLoading={applyingPreset}
        okText="批量写入规则"
        width={600}
        destroyOnHidden
      >
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          <div>
            <Typography.Text strong>选择预设：</Typography.Text>
            <Select
              style={{ width: '100%', marginTop: 6 }}
              value={selectedPresetId}
              onChange={setSelectedPresetId}
              options={presets.map((p) => ({
                label: `${p.name}${p.builtin ? ' [内置]' : ''}`,
                value: p.id,
              }))}
            />
          </div>

          <Card size="small" title="可选：将预设中的来源 IP 替换为我的当前出口 IP">
            <Space orientation="vertical" size="small" style={{ width: '100%' }}>
              <VisitorIpPills
                ips={visitorIps}
                detecting={detectingVisitorIps}
                onRefresh={() => void detectVisitorIps()}
                onSelectIp={(cidr) =>
                  setOverrideCidrs((prev) => (prev.includes(cidr) ? prev : [...prev, cidr]))
                }
                onSelectAll={(cidrs) =>
                  setOverrideCidrs((prev) => Array.from(new Set([...prev, ...cidrs])))
                }
              />
              {overrideCidrs.length > 0 && (
                <Space wrap>
                  <span>已覆盖为：</span>
                  {overrideCidrs.map((c) => (
                    <Tag
                      key={c}
                      closable
                      color="blue"
                      onClose={() => setOverrideCidrs((prev) => prev.filter((x) => x !== c))}
                    >
                      {c}
                    </Tag>
                  ))}
                </Space>
              )}
            </Space>
          </Card>

          {selectedPreset && (
            <Card size="small" title={`即将下发 ${buildPresetCommands().length} 条规则预览`}>
              <Space wrap size={4}>
                {buildPresetCommands().map((r, i) => (
                  <Tag key={i} variant="filled">
                    {`${r.direction === 'inbound' ? '入站' : '出站'} ${r.protocol.toUpperCase()}/${r.portRange} -> ${r.cidr}`}
                  </Tag>
                ))}
              </Space>
            </Card>
          )}
        </Space>
      </Modal>

      <Modal
        title={editingPreset ? `编辑预设 · ${editingPreset.name}` : '新建规则预设'}
        open={presetModalOpen}
        onCancel={() => setPresetModalOpen(false)}
        onOk={() => void presetForm.submit()}
        confirmLoading={savingPreset}
        width={680}
        destroyOnHidden
      >
        <Form form={presetForm} layout="vertical" onFinish={handleSavePreset}>
          <Form.Item name="name" label="预设名称" rules={[{ required: true, message: '请输入名称' }]}>
            <Input maxLength={64} placeholder="例如：运维面板常用端口" />
          </Form.Item>
          <Form.Item name="description" label="说明">
            <Input maxLength={255} placeholder="可选描述" />
          </Form.Item>

          <Form.List name="rules">
            {(fields, { add, remove }) => (
              <Space orientation="vertical" style={{ width: '100%' }}>
                {fields.map(({ key, name }) => (
                  <Row key={key} gutter={8} align="middle">
                    <Col span={4}>
                      <Form.Item name={[name, 'direction']} initialValue="inbound" style={{ marginBottom: 8 }}>
                        <Select
                          options={[
                            { label: '入站', value: 'inbound' },
                            { label: '出站', value: 'outbound' },
                          ]}
                        />
                      </Form.Item>
                    </Col>
                    <Col span={4}>
                      <Form.Item name={[name, 'protocol']} initialValue="tcp" style={{ marginBottom: 8 }}>
                        <Select
                          options={[
                            { label: 'TCP', value: 'tcp' },
                            { label: 'UDP', value: 'udp' },
                            { label: 'ICMP', value: 'icmp' },
                            { label: 'ALL', value: 'all' },
                          ]}
                        />
                      </Form.Item>
                    </Col>
                    <Col span={5}>
                      <Form.Item name={[name, 'portRange']} initialValue="22" style={{ marginBottom: 8 }}>
                        <Input placeholder="端口如 8080" />
                      </Form.Item>
                    </Col>
                    <Col span={6}>
                      <Form.Item name={[name, 'cidr']} initialValue="0.0.0.0/0" style={{ marginBottom: 8 }}>
                        <Input placeholder="0.0.0.0/0" />
                      </Form.Item>
                    </Col>
                    <Col span={4}>
                      <Form.Item name={[name, 'description']} style={{ marginBottom: 8 }}>
                        <Input placeholder="备注" />
                      </Form.Item>
                    </Col>
                    <Col span={1}>
                      {fields.length > 1 && (
                        <Button type="text" danger icon={<DeleteOutlined />} onClick={() => remove(name)} />
                      )}
                    </Col>
                  </Row>
                ))}
                <Button
                  type="dashed"
                  icon={<PlusOutlined />}
                  onClick={() =>
                    add({
                      direction: 'inbound',
                      action: 'allow',
                      protocol: 'tcp',
                      portRange: '443',
                      cidr: '0.0.0.0/0',
                      priority: 1,
                      description: '',
                    })
                  }
                  block
                >
                  添加一条模板规则
                </Button>
              </Space>
            )}
          </Form.List>
        </Form>
      </Modal>
    </Space>
  );
};

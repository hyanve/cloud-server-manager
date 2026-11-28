import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  KeyOutlined,
  LockOutlined,
  PlusOutlined,
  ThunderboltOutlined,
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
  Segmented,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import type {
  GenerateSshKeyPayload,
  SaveSshCredentialPayload,
  SshAuthType,
  SshCredential,
} from '../types/api';
import { formatTimestamp } from '../utils/format';

export const SshCredentialsPage: React.FC = () => {
  const { message } = AntdApp.useApp();
  const [form] = Form.useForm<SaveSshCredentialPayload>();
  const [genForm] = Form.useForm<GenerateSshKeyPayload>();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [credentials, setCredentials] = useState<SshCredential[]>([]);
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<SshCredential | null>(null);
  const [saving, setSaving] = useState(false);
  const [authType, setAuthType] = useState<SshAuthType>('private_key');

  const [genOpen, setGenOpen] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [generatedResult, setGeneratedResult] = useState<SshCredential | null>(null);

  const loadCredentials = useCallback(async () => {
    setLoading(true);
    try {
      setCredentials(await api.sshCredentials.list());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadCredentials();
  }, [loadCredentials]);

  const openCreate = () => {
    setEditing(null);
    setAuthType('private_key');
    form.resetFields();
    form.setFieldsValue({
      authType: 'private_key',
      defaultUsername: 'root',
    });
    setModalOpen(true);
  };

  const openEdit = (record: SshCredential) => {
    setEditing(record);
    setAuthType(record.authType);
    form.resetFields();
    form.setFieldsValue({
      name: record.name,
      authType: record.authType,
      defaultUsername: record.defaultUsername ?? '',
      description: record.description ?? '',
    });
    setModalOpen(true);
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        form.setFieldValue('privateKey', reader.result);
        message.success(`已读取私钥文件: ${file.name}`);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleSave = async () => {
    const values = await form.validateFields();
    setSaving(true);
    try {
      const payload: SaveSshCredentialPayload = {
        ...values,
        authType,
      };
      if (editing) {
        await api.sshCredentials.update(editing.id, payload);
        message.success('SSH 凭证已更新');
      } else {
        await api.sshCredentials.create(payload);
        message.success('SSH 凭证已创建');
      }
      setModalOpen(false);
      await loadCredentials();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '保存 SSH 凭证失败');
    } finally {
      setSaving(false);
    }
  };

  const handleGenerate = async () => {
    const values = await genForm.validateFields();
    setGenerating(true);
    try {
      const created = await api.sshCredentials.generate(values);
      setGeneratedResult(created);
      message.success('已生成 Ed25519 密钥对');
      await loadCredentials();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '生成密钥对失败');
    } finally {
      setGenerating(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.sshCredentials.delete(id);
      message.success('SSH 凭证已删除');
      await loadCredentials();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '删除失败');
    }
  };

  const copyText = async (text: string, label: string) => {
    await navigator.clipboard.writeText(text);
    message.success(`已复制${label}`);
  };

  const columns: ColumnsType<SshCredential> = [
    {
      title: '凭证名称',
      render: (_, record) => (
        <Space orientation="vertical" size={0}>
          <span style={{ fontWeight: 500 }}>{record.name}</span>
          {record.description && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {record.description}
            </Typography.Text>
          )}
        </Space>
      ),
    },
    {
      title: '认证方式',
      width: 140,
      render: (_, record) =>
        record.authType === 'private_key' ? (
          <Tag color="blue" icon={<KeyOutlined />} variant="filled">
            私钥 {record.keyAlgorithm ? `(${record.keyAlgorithm})` : ''}
          </Tag>
        ) : (
          <Tag color="gold" icon={<LockOutlined />} variant="filled">
            密码认证
          </Tag>
        ),
    },
    {
      title: '默认用户名',
      dataIndex: 'defaultUsername',
      width: 130,
      render: (v: string | null) => v || <Typography.Text type="secondary">-</Typography.Text>,
    },
    {
      title: '公钥指纹 (SHA-256)',
      dataIndex: 'fingerprint',
      render: (fp: string | null) =>
        fp ? (
          <Typography.Text code copyable={{ text: fp }} style={{ fontSize: 12 }}>
            {fp}
          </Typography.Text>
        ) : (
          <Typography.Text type="secondary">-</Typography.Text>
        ),
    },
    {
      title: '更新时间',
      dataIndex: 'updatedAt',
      width: 165,
      render: (v: number) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatTimestamp(v)}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      width: 220,
      render: (_, record) => (
        <Space size="small">
          {record.publicKey && (
            <Button
              size="small"
              icon={<CopyOutlined />}
              onClick={() => void copyText(record.publicKey!, 'OpenSSH 公钥')}
            >
              公钥
            </Button>
          )}
          <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(record)}>
            编辑
          </Button>
          <Popconfirm
            title={`确认删除 SSH 凭证 "${record.name}"？`}
            description="已绑定此凭证的云服务器将自动解除绑定。"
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
            <KeyOutlined />
            <span>SSH 凭证</span>
          </Space>
        }
        extra={
          <Space>
            <Button
              icon={<ThunderboltOutlined />}
              onClick={() => {
                setGeneratedResult(null);
                genForm.resetFields();
                genForm.setFieldsValue({ defaultUsername: 'root' });
                setGenOpen(true);
              }}
            >
              一键生成 Ed25519 密钥对
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
              新增 SSH 凭证
            </Button>
          </Space>
        }
      >
        <Table
          rowKey="id"
          loading={loading}
          columns={columns}
          dataSource={credentials}
          pagination={{ pageSize: 20, showSizeChanger: true }}
        />
      </Card>

      <Modal
        title={editing ? `编辑 SSH 凭证: ${editing.name}` : '新增 SSH 凭证'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={() => void handleSave()}
        confirmLoading={saving}
        width={620}
        destroyOnHidden
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item name="name" label="凭证名称" rules={[{ required: true, message: '请输入凭证名称' }]}>
            <Input placeholder="例如：生产环境 Ed25519 主密钥" maxLength={64} />
          </Form.Item>

          <Form.Item label="认证类型">
            <Segmented
              value={authType}
              onChange={(val) => {
                const next = val as SshAuthType;
                setAuthType(next);
                form.setFieldValue('authType', next);
              }}
              options={[
                { label: 'SSH 私钥 (Ed25519 / RSA / ECDSA)', value: 'private_key' },
                { label: '密码认证', value: 'password' },
              ]}
            />
          </Form.Item>
          <Form.Item name="authType" hidden>
            <Input />
          </Form.Item>

          <Form.Item name="defaultUsername" label="默认用户名（可选）">
            <Input placeholder="例如：root / ubuntu / admin" maxLength={64} />
          </Form.Item>

          {authType === 'password' ? (
            <Form.Item
              name="password"
              label={editing && editing.authType === 'password' ? '登录密码（留空则保持原密码不变）' : 'SSH 登录密码'}
              rules={
                editing && editing.authType === 'password'
                  ? []
                  : [{ required: true, message: '请输入 SSH 登录密码' }]
              }
            >
              <Input.Password placeholder="输入 SSH 登录密码" />
            </Form.Item>
          ) : (
            <>
              <Form.Item
                name="privateKey"
                label={
                  <Space>
                    <span>
                      {editing && editing.authType === 'private_key'
                        ? 'OpenSSH / PEM 私钥（留空保持原私钥不变）'
                        : 'OpenSSH / PEM 私钥'}
                    </span>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".pem,.key,.txt,*"
                      style={{ display: 'none' }}
                      onChange={handleFileSelect}
                    />
                    <Button size="small" icon={<UploadOutlined />} onClick={() => fileInputRef.current?.click()}>
                      从本地文件导入
                    </Button>
                  </Space>
                }
                rules={
                  editing && editing.authType === 'private_key'
                    ? []
                    : [{ required: true, message: '请粘贴或导入私钥内容' }]
                }
              >
                <Input.TextArea
                  rows={6}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;...&#10;-----END OPENSSH PRIVATE KEY-----"
                  style={{ fontFamily: 'monospace', fontSize: 12 }}
                />
              </Form.Item>

              <Form.Item name="passphrase" label="私钥口令 Passphrase（无加密可留空）">
                <Input.Password placeholder="若私钥设有密码保护，请在此填写" />
              </Form.Item>
            </>
          )}

          <Form.Item name="description" label="备注说明（可选）">
            <Input placeholder="用途或关联环境备注" maxLength={256} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="一键生成 Ed25519 密钥对"
        open={genOpen}
        onCancel={() => setGenOpen(false)}
        footer={
          generatedResult
            ? [
                <Button key="close" type="primary" onClick={() => setGenOpen(false)}>
                  完成
                </Button>,
              ]
            : undefined
        }
        onOk={generatedResult ? undefined : () => void handleGenerate()}
        confirmLoading={generating}
        okText="立即生成并入库"
        width={600}
        destroyOnHidden
      >
        {generatedResult ? (
          <Space orientation="vertical" size="middle" style={{ width: '100%', marginTop: 8 }}>
            <Alert
              type="success"
              showIcon
              title="Ed25519 密钥对已生成（公钥仅便于此时复制，请及时部署）"
              description={`指纹: ${generatedResult.fingerprint ?? '-'}`}
            />
            <div>
              <Typography.Text strong>请复制以下公钥追加至目标服务器 `~/.ssh/authorized_keys`：</Typography.Text>
              <Input.TextArea
                readOnly
                rows={4}
                value={generatedResult.publicKey ?? ''}
                style={{ marginTop: 8, fontFamily: 'monospace', fontSize: 12 }}
              />
            </div>
            <Button
              type="primary"
              icon={<CopyOutlined />}
              onClick={() => void copyText(generatedResult.publicKey ?? '', 'OpenSSH 公钥')}
              block
            >
              一键复制公钥
            </Button>
          </Space>
        ) : (
          <Form form={genForm} layout="vertical" style={{ marginTop: 12 }}>
            <Form.Item name="name" label="凭证名称" rules={[{ required: true, message: '请输入凭证名称' }]}>
              <Input placeholder="例如：HK-Cluster-Ed25519" maxLength={64} />
            </Form.Item>
            <Form.Item name="defaultUsername" label="默认用户名">
              <Input placeholder="root" maxLength={64} />
            </Form.Item>
            <Form.Item name="comment" label="公钥注释（可选）">
              <Input placeholder="默认使用 <名称>@cloud-server-manager" maxLength={128} />
            </Form.Item>
            <Form.Item name="description" label="备注（可选）">
              <Input maxLength={256} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </Space>
  );
};

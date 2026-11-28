import React, { useEffect, useState } from 'react';
import {
  ApiOutlined,
  CodeOutlined,
  KeyOutlined,
  SafetyCertificateOutlined,
  SaveOutlined,
} from '@ant-design/icons';
import {
  Alert,
  App as AntdApp,
  Button,
  Checkbox,
  Form,
  Input,
  InputNumber,
  Modal,
  Select,
  Space,
  Tag,
  Typography,
} from 'antd';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import { IpWithFlag } from './IpWithFlag';
import type { ProxyProfile, ServerInstance, SshCredential, SshTestResult } from '../types/api';

interface ServerSshConfigModalProps {
  open: boolean;
  server: ServerInstance | null;
  onClose: () => void;
  onSaved: (updated: ServerInstance) => void;
  onSaveAndConnect?: (updated: ServerInstance) => void;
}

interface FormValues {
  sshHostOverride?: string;
  sshPort: number;
  sshUsername: string;
  sshCredentialId?: string;
  sshProxyId?: string;
  resetHostKeyFingerprint?: boolean;
}

export const ServerSshConfigModal: React.FC<ServerSshConfigModalProps> = ({
  open,
  server,
  onClose,
  onSaved,
  onSaveAndConnect,
}) => {
  const { message } = AntdApp.useApp();
  const navigate = useNavigate();
  const [form] = Form.useForm<FormValues>();

  const [credentials, setCredentials] = useState<SshCredential[]>([]);
  const [proxies, setProxies] = useState<ProxyProfile[]>([]);
  const [loadingOptions, setLoadingOptions] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<SshTestResult | null>(null);

  useEffect(() => {
    if (!open || !server) return;
    setTestResult(null);
    form.setFieldsValue({
      sshHostOverride: server.sshHostOverride ?? '',
      sshPort: server.sshPort || 22,
      sshUsername: server.sshUsername || 'root',
      sshCredentialId: server.sshCredentialId ?? undefined,
      sshProxyId: server.sshProxyId ?? undefined,
      resetHostKeyFingerprint: false,
    });

    setLoadingOptions(true);
    Promise.all([api.sshCredentials.list(), api.proxies.list()])
      .then(([creds, prxs]) => {
        setCredentials(creds);
        setProxies(prxs);
      })
      .finally(() => setLoadingOptions(false));
  }, [open, server, form]);

  const handleTest = async () => {
    if (!server) return;
    const values = await form.validateFields();
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.servers.testSsh(server.id, {
        sshHostOverride: values.sshHostOverride?.trim() || null,
        sshPort: values.sshPort,
        sshUsername: values.sshUsername.trim(),
        sshCredentialId: values.sshCredentialId || null,
        sshProxyId: values.sshProxyId || null,
        proxyOverrideProvided: true,
        resetHostKeyFingerprint: Boolean(values.resetHostKeyFingerprint),
      });
      setTestResult(res);
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : 'SSH 连通性测试失败');
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async (connectAfter: boolean) => {
    if (!server) return;
    const values = await form.validateFields();
    setSaving(true);
    try {
      const updated = await api.servers.updateSshConfig(server.id, {
        sshHostOverride: values.sshHostOverride?.trim() || null,
        sshPort: values.sshPort,
        sshUsername: values.sshUsername.trim() || 'root',
        sshCredentialId: values.sshCredentialId || null,
        sshProxyId: values.sshProxyId || null,
        resetHostKeyFingerprint: Boolean(values.resetHostKeyFingerprint),
      });
      message.success(`已保存 ${server.name} 的 SSH 连接配置`);
      onSaved(updated);
      if (connectAfter && onSaveAndConnect) {
        onSaveAndConnect(updated);
      } else {
        onClose();
      }
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '保存 SSH 配置失败');
    } finally {
      setSaving(false);
    }
  };

  const defaultIp = server?.ipv4Public || server?.ipv6Public;

  return (
    <Modal
      title={`SSH 连接配置 · ${server?.name ?? ''}`}
      open={open}
      onCancel={onClose}
      width={600}
      destroyOnHidden
      footer={
        <Space style={{ width: '100%', justifyContent: 'space-between' }}>
          <Button icon={<ApiOutlined />} loading={testing} onClick={() => void handleTest()}>
            测试 SSH 连通性
          </Button>
          <Space>
            <Button onClick={onClose}>取消</Button>
            <Button icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave(false)}>
              仅保存
            </Button>
            {onSaveAndConnect && (
              <Button
                type="primary"
                icon={<CodeOutlined />}
                loading={saving}
                onClick={() => void handleSave(true)}
              >
                保存并打开终端
              </Button>
            )}
          </Space>
        </Space>
      }
    >
      {server && (
        <Space orientation="vertical" size="middle" style={{ width: '100%', marginTop: 8 }}>
          <Space wrap>
            <Typography.Text type="secondary">默认公网地址:</Typography.Text>
            {defaultIp ? (
              <IpWithFlag ip={defaultIp} countryCode={server.countryCode} copyable />
            ) : (
              <Tag color="warning">无公网 IP，请填写自定义连接地址</Tag>
            )}
          </Space>

          <Form form={form} layout="vertical">
            <Form.Item
              name="sshHostOverride"
              label="连接地址覆盖（可选）"
            >
              <Input placeholder={defaultIp ? `留空默认使用 ${defaultIp}` : '例如：10.0.0.12 或 ssh.example.com'} />
            </Form.Item>

            <Space style={{ width: '100%' }} size="middle" align="start">
              <Form.Item
                name="sshPort"
                label="SSH 端口"
                rules={[{ required: true, message: '请输入端口' }]}
                style={{ width: 150 }}
              >
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>

              <Form.Item
                name="sshUsername"
                label="登录用户名"
                rules={[{ required: true, message: '请输入 SSH 用户名' }]}
                style={{ flex: 1, minWidth: 220 }}
              >
                <Input placeholder="root" />
              </Form.Item>
            </Space>

            <Form.Item
              name="sshCredentialId"
              label={
                <Space>
                  <span>SSH 凭证（密钥 / 密码）</span>
                  <Button
                    type="link"
                    size="small"
                    icon={<KeyOutlined />}
                    style={{ padding: 0 }}
                    onClick={() => {
                      onClose();
                      navigate('/ssh-credentials');
                    }}
                  >
                    管理凭证库
                  </Button>
                </Space>
              }
            >
              <Select
                allowClear
                loading={loadingOptions}
                placeholder="选择已保存在保险库的 SSH 凭证"
                onChange={(credId: string | undefined) => {
                  const found = credentials.find((c) => c.id === credId);
                  if (found?.defaultUsername) {
                    form.setFieldValue('sshUsername', found.defaultUsername);
                  }
                }}
                options={credentials.map((c) => ({
                  label: `${c.name} (${c.authType === 'private_key' ? c.keyAlgorithm ?? '私钥' : '密码'})`,
                  value: c.id,
                }))}
              />
            </Form.Item>

            <Form.Item
              name="sshProxyId"
              label="SSH 代理节点（可选）"
            >
              <Select
                allowClear
                loading={loadingOptions}
                placeholder="直连（不使用代理）"
                options={proxies.map((p) => ({
                  label: `${p.name} [${p.type.toUpperCase()} ${p.host}:${p.port}]${p.enabled ? '' : ' (已禁用)'}`,
                  value: p.id,
                  disabled: !p.enabled,
                }))}
              />
            </Form.Item>

            {server.sshHostKeyFingerprint && (
              <Form.Item name="resetHostKeyFingerprint" valuePropName="checked" style={{ marginBottom: 4 }}>
                <Checkbox>
                  <Space size={6}>
                    <SafetyCertificateOutlined />
                    <span>重置已信任主机指纹：</span>
                    <Typography.Text code style={{ fontSize: 12 }}>
                      {server.sshHostKeyFingerprint}
                    </Typography.Text>
                  </Space>
                </Checkbox>
              </Form.Item>
            )}
          </Form>

          {testResult && (
            <Alert
              showIcon
              type={testResult.reachable ? 'success' : 'error'}
              title={
                testResult.reachable
                  ? `SSH 认证通过 · 耗时 ${testResult.latencyMs} ms · 链路: ${testResult.proxyUsed ?? '直连'}`
                  : `SSH 连通性测试失败 (${testResult.proxyUsed ?? '直连'})`
              }
              description={
                testResult.reachable
                  ? `Banner: ${testResult.serverBanner ?? '-'} | 主机指纹: ${testResult.hostFingerprint ?? '-'}`
                  : testResult.errorMessage
              }
            />
          )}
        </Space>
      )}
    </Modal>
  );
};

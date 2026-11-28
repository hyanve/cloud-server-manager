import React, { useCallback, useEffect, useState } from 'react';
import {
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  KeyOutlined,
  LaptopOutlined,
  LockOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyOutlined,
} from '@ant-design/icons';
import { startRegistration } from '@simplewebauthn/browser';
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Col,
  Form,
  Input,
  Modal,
  Popconfirm,
  QRCode,
  Row,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import { IpWithFlag } from '../components/IpWithFlag';
import type { PasskeyItem, SecurityOverview, SessionItem, TotpSetupInfo } from '../types/api';
import { formatTimestamp, getBrowserDeviceName } from '../utils/format';

export const SecurityPage: React.FC = () => {
  const { message } = AntdApp.useApp();

  const [overview, setOverview] = useState<SecurityOverview | null>(null);
  const [passkeys, setPasskeys] = useState<PasskeyItem[]>([]);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [loading, setLoading] = useState(true);

  const [addPasskeyOpen, setAddPasskeyOpen] = useState(false);
  const [newPasskeyLabel, setNewPasskeyLabel] = useState(() => getBrowserDeviceName());
  const [addingPasskey, setAddingPasskey] = useState(false);

  const [renamingPasskey, setRenamingPasskey] = useState<PasskeyItem | null>(null);
  const [renameValue, setRenameValue] = useState('');

  const [totpModalOpen, setTotpModalOpen] = useState(false);
  const [totpSetupInfo, setTotpSetupInfo] = useState<TotpSetupInfo | null>(null);
  const [totpForm] = Form.useForm();

  const [disableTotpOpen, setDisableTotpOpen] = useState(false);
  const [disableTotpForm] = Form.useForm();

  const [regenCodesOpen, setRegenCodesOpen] = useState(false);
  const [freshCodes, setFreshCodes] = useState<string[] | null>(null);
  const [regenForm] = Form.useForm();

  const [passwordForm] = Form.useForm();
  const [changingPassword, setChangingPassword] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, pks, sess] = await Promise.all([
        api.security.getOverview(),
        api.security.listPasskeys(),
        api.security.listSessions(),
      ]);
      setOverview(ov);
      setPasskeys(pks);
      setSessions(sess);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleAddPasskey = async () => {
    setAddingPasskey(true);
    try {
      const options = await api.security.getPasskeyRegisterOptions();
      const attestation = await startRegistration({ optionsJSON: options });
      await api.security.registerPasskey(
        newPasskeyLabel.trim() || getBrowserDeviceName(),
        JSON.stringify(attestation),
      );
      message.success('Passkey 添加成功');
      setAddPasskeyOpen(false);
      await loadAll();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '添加 Passkey 失败');
    } finally {
      setAddingPasskey(false);
    }
  };

  const handleRenamePasskey = async () => {
    if (!renamingPasskey || !renameValue.trim()) return;
    try {
      await api.security.renamePasskey(renamingPasskey.id, renameValue.trim());
      message.success('设备名称已更新');
      setRenamingPasskey(null);
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '重命名失败');
    }
  };

  const handleDeletePasskey = async (id: string) => {
    try {
      await api.security.deletePasskey(id);
      message.success('Passkey 已移除');
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '删除失败');
    }
  };

  const handleOpenTotpModal = async () => {
    try {
      const info = await api.security.getTotpSetupOptions();
      setTotpSetupInfo(info);
      totpForm.resetFields();
      setTotpModalOpen(true);
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '获取 TOTP 配置失败');
    }
  };

  const handleEnableTotp = async (values: { currentPassword: string; code: string }) => {
    try {
      await api.security.enableTotp(values.currentPassword, values.code);
      message.success('TOTP 验证器已更新');
      setTotpModalOpen(false);
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '启用失败');
    }
  };

  const handleDisableTotp = async (values: { currentPassword: string }) => {
    try {
      await api.security.disableTotp(values.currentPassword);
      message.success('TOTP 已关闭');
      setDisableTotpOpen(false);
      disableTotpForm.resetFields();
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '关闭 TOTP 失败');
    }
  };

  const handleRegenerateCodes = async (values: { currentPassword: string }) => {
    try {
      const res = await api.security.regenerateRecoveryCodes(values.currentPassword);
      setFreshCodes(res.recoveryCodes);
      regenForm.resetFields();
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '重新生成失败');
    }
  };

  const handleChangePassword = async (values: { currentPassword: string; newPassword: string }) => {
    setChangingPassword(true);
    try {
      await api.security.changePassword(values.currentPassword, values.newPassword);
      message.success('主密码已修改，其他设备会话已自动注销');
      passwordForm.resetFields();
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '修改主密码失败');
    } finally {
      setChangingPassword(false);
    }
  };

  const handleRevokeSession = async (id: string) => {
    try {
      await api.security.revokeSession(id);
      message.success('会话已注销');
      await loadAll();
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '操作失败');
    }
  };

  const passkeyColumns: ColumnsType<PasskeyItem> = [
    { title: '设备名称', dataIndex: 'label' },
    { title: '绑定时间', dataIndex: 'createdAt', render: (v: number) => formatTimestamp(v) },
    { title: '最近使用', dataIndex: 'lastUsedAt', render: (v: number | null) => formatTimestamp(v) },
    {
      title: '操作',
      width: 160,
      render: (_, record) => (
        <Space>
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => {
              setRenamingPasskey(record);
              setRenameValue(record.label);
            }}
          >
            重命名
          </Button>
          <Popconfirm
            title="确认移除该 Passkey？"
            description="若未启用 TOTP 且这是最后一把 Passkey，将无法移除。"
            onConfirm={() => void handleDeletePasskey(record.id)}
          >
            <Button size="small" danger icon={<DeleteOutlined />} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const sessionColumns: ColumnsType<SessionItem> = [
    {
      title: '设备',
      render: (_, record) => (
        <Space>
          <span>{record.deviceName}</span>
          <Tag>{record.clientType}</Tag>
          {record.current && <Tag color="success">当前会话</Tag>}
        </Space>
      ),
    },
    {
      title: '来源 IP',
      render: (_, record) => <IpWithFlag ip={record.ipAddress} countryCode={record.countryCode} />,
    },
    { title: '最近活跃', dataIndex: 'lastActiveAt', render: (v: number) => formatTimestamp(v) },
    { title: '过期时间', dataIndex: 'expiresAt', render: (v: number) => formatTimestamp(v) },
    {
      title: '操作',
      width: 100,
      render: (_, record) =>
        record.current ? (
          '-'
        ) : (
          <Popconfirm title="确认下线该设备会话？" onConfirm={() => void handleRevokeSession(record.id)}>
            <Button size="small" danger>
              下线
            </Button>
          </Popconfirm>
        ),
    },
  ];

  return (
    <Card
      loading={loading}
      title={
        <Space>
          <SafetyOutlined />
          <span>安全中心</span>
        </Space>
      }
    >
      <Tabs
        items={[
          {
            key: 'passkeys',
            label: (
              <span>
                <KeyOutlined /> Passkey 通行密钥 ({passkeys.length})
              </span>
            ),
            children: (
              <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Button
                    type="primary"
                    icon={<PlusOutlined />}
                    onClick={() => {
                      setNewPasskeyLabel(getBrowserDeviceName());
                      setAddPasskeyOpen(true);
                    }}
                  >
                    添加 Passkey
                  </Button>
                </div>
                <Table rowKey="id" columns={passkeyColumns} dataSource={passkeys} pagination={false} />
              </Space>
            ),
          },
          {
            key: 'totp',
            label: (
              <span>
                <SafetyOutlined /> 验证器与恢复码
              </span>
            ),
            children: (
              <Row gutter={[16, 16]}>
                <Col xs={24} md={12}>
                  <Card size="small" title="TOTP 动态验证器">
                    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                      <Space>
                        <span>当前状态：</span>
                        {overview?.totpEnabled ? <Tag color="success">已启用</Tag> : <Tag color="default">未启用</Tag>}
                      </Space>
                      <Space wrap>
                        <Button type="primary" onClick={() => void handleOpenTotpModal()}>
                          {overview?.totpEnabled ? '重置 TOTP 密钥' : '启用 TOTP'}
                        </Button>
                        {overview?.totpEnabled && (
                          <Button danger onClick={() => setDisableTotpOpen(true)}>
                            关闭 TOTP
                          </Button>
                        )}
                      </Space>
                    </Space>
                  </Card>
                </Col>

                <Col xs={24} md={12}>
                  <Card size="small" title="应急恢复码">
                    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                      <Space>
                        <span>剩余未使用：</span>
                        <Tag color={(overview?.remainingRecoveryCodes ?? 0) <= 2 ? 'warning' : 'blue'}>
                          {overview?.remainingRecoveryCodes ?? 0} 个
                        </Tag>
                      </Space>
                      <Button
                        icon={<ReloadOutlined />}
                        onClick={() => {
                          setFreshCodes(null);
                          setRegenCodesOpen(true);
                        }}
                      >
                        重新生成 8 个恢复码
                      </Button>
                    </Space>
                  </Card>
                </Col>
              </Row>
            ),
          },
          {
            key: 'password',
            label: (
              <span>
                <LockOutlined /> 修改主密码
              </span>
            ),
            children: (
              <Form
                form={passwordForm}
                layout="vertical"
                onFinish={handleChangePassword}
                style={{ maxWidth: 420 }}
              >
                <Form.Item name="currentPassword" label="当前主密码" rules={[{ required: true, message: '请输入当前主密码' }]}>
                  <Input.Password />
                </Form.Item>
                <Form.Item
                  name="newPassword"
                  label="新主密码（至少 10 位）"
                  rules={[
                    { required: true, message: '请输入新主密码' },
                    { min: 10, message: '新主密码长度至少 10 位' },
                  ]}
                >
                  <Input.Password />
                </Form.Item>
                <Form.Item
                  name="confirmPassword"
                  label="确认新主密码"
                  dependencies={['newPassword']}
                  rules={[
                    { required: true, message: '请再次输入新主密码' },
                    ({ getFieldValue }) => ({
                      validator(_, value) {
                        if (!value || getFieldValue('newPassword') === value) {
                          return Promise.resolve();
                        }
                        return Promise.reject(new Error('两次输入的新主密码不一致'));
                      },
                    }),
                  ]}
                >
                  <Input.Password />
                </Form.Item>
                <Button type="primary" htmlType="submit" loading={changingPassword}>
                  确认修改主密码
                </Button>
              </Form>
            ),
          },
          {
            key: 'sessions',
            label: (
              <span>
                <LaptopOutlined /> 活跃会话 ({sessions.length})
              </span>
            ),
            children: (
              <Table rowKey="id" columns={sessionColumns} dataSource={sessions} pagination={false} />
            ),
          },
        ]}
      />

      <Modal
        title="添加新的 Passkey"
        open={addPasskeyOpen}
        onCancel={() => setAddPasskeyOpen(false)}
        onOk={() => void handleAddPasskey()}
        confirmLoading={addingPasskey}
        okText="开始注册"
        destroyOnHidden
      >
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Typography.Text type="secondary">请为这把 Passkey 设置设备名称：</Typography.Text>
          <Input
            value={newPasskeyLabel}
            onChange={(e) => setNewPasskeyLabel(e.target.value)}
            placeholder="例如：iPhone 16 Pro / YubiKey 5C"
            maxLength={64}
          />
        </Space>
      </Modal>

      <Modal
        title="重命名 Passkey"
        open={Boolean(renamingPasskey)}
        onCancel={() => setRenamingPasskey(null)}
        onOk={() => void handleRenamePasskey()}
        destroyOnHidden
      >
        <Input value={renameValue} onChange={(e) => setRenameValue(e.target.value)} maxLength={64} />
      </Modal>

      <Modal
        title="配置 TOTP 动态验证器"
        open={totpModalOpen}
        onCancel={() => setTotpModalOpen(false)}
        footer={null}
        destroyOnHidden
      >
        {totpSetupInfo && (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8 }}>
              <QRCode value={totpSetupInfo.otpAuthUri} size={160} bgColor="#ffffff" color="#000000" />
              <Typography.Text copyable code>
                {totpSetupInfo.secret}
              </Typography.Text>
            </div>
            <Form form={totpForm} layout="vertical" onFinish={handleEnableTotp}>
              <Form.Item name="currentPassword" label="当前主密码" rules={[{ required: true }]}>
                <Input.Password />
              </Form.Item>
              <Form.Item
                name="code"
                label="6 位动态验证码"
                rules={[{ required: true, pattern: /^\d{6}$/, message: '请输入 6 位数字' }]}
              >
                <Input maxLength={6} placeholder="000000" />
              </Form.Item>
              <Button type="primary" htmlType="submit" block>
                验证并启用 TOTP
              </Button>
            </Form>
          </Space>
        )}
      </Modal>

      <Modal
        title="关闭 TOTP 验证器"
        open={disableTotpOpen}
        onCancel={() => setDisableTotpOpen(false)}
        footer={null}
        destroyOnHidden
      >
        <Form form={disableTotpForm} layout="vertical" onFinish={handleDisableTotp}>
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 16 }}
            title="安全校验"
            description="仅当账号已绑定至少一把 Passkey 时才允许关闭 TOTP。"
          />
          <Form.Item name="currentPassword" label="请输入当前主密码确认" rules={[{ required: true }]}>
            <Input.Password />
          </Form.Item>
          <Button type="primary" danger htmlType="submit" block>
            确认关闭 TOTP
          </Button>
        </Form>
      </Modal>

      <Modal
        title="重新生成应急恢复码"
        open={regenCodesOpen}
        onCancel={() => setRegenCodesOpen(false)}
        footer={null}
        destroyOnHidden
      >
        {!freshCodes ? (
          <Form form={regenForm} layout="vertical" onFinish={handleRegenerateCodes}>
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 16 }}
              title="重新生成将使旧的恢复码立即作废"
            />
            <Form.Item name="currentPassword" label="请输入当前主密码确认" rules={[{ required: true }]}>
              <Input.Password />
            </Form.Item>
            <Button type="primary" htmlType="submit" block>
              生成新的 8 组恢复码
            </Button>
          </Form>
        ) : (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Alert type="success" showIcon title="请立即保存以下新恢复码（仅展示一次）" />
            <div className="recovery-code-grid">
              {freshCodes.map((code) => (
                <div key={code} className="recovery-code-item">
                  {code}
                </div>
              ))}
            </div>
            <Button
              icon={<CopyOutlined />}
              onClick={async () => {
                await navigator.clipboard.writeText(freshCodes.join('\n'));
                message.success('已复制到剪贴板');
              }}
              block
            >
              复制全部恢复码
            </Button>
          </Space>
        )}
      </Modal>
    </Card>
  );
};

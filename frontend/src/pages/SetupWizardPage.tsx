import React, { useState } from 'react';
import {
  CheckCircleOutlined,
  CopyOutlined,
  DownloadOutlined,
  KeyOutlined,
  LockOutlined,
  SafetyCertificateOutlined,
  SafetyOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { startRegistration } from '@simplewebauthn/browser';
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Checkbox,
  Col,
  Divider,
  Form,
  Input,
  QRCode,
  Row,
  Space,
  Steps,
  Tag,
  Typography,
} from 'antd';
import { api } from '../api/endpoints';
import { ApiError, setAccessToken } from '../api/http';
import { useSystem } from '../context/SystemContext';
import type { TotpSetupInfo } from '../types/api';
import { getBrowserDeviceName } from '../utils/format';

export const SetupWizardPage: React.FC = () => {
  const { refreshStatus } = useSystem();
  const { message } = AntdApp.useApp();

  const [step, setStep] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [setupToken, setSetupToken] = useState<string | null>(null);
  const [totpSetup, setTotpSetup] = useState<TotpSetupInfo | null>(null);

  const [boundPasskeys, setBoundPasskeys] = useState<Array<{ id: string; label: string }>>([]);
  const [passkeyLabel, setPasskeyLabel] = useState(() => getBrowserDeviceName());
  const [passkeyLoading, setPasskeyLoading] = useState(false);

  const [totpBound, setTotpBound] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [totpLoading, setTotpLoading] = useState(false);

  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [pendingToken, setPendingToken] = useState<string | null>(null);
  const [confirmedSaved, setConfirmedSaved] = useState(false);

  const handleStep1Submit = async (values: { username: string; password: string }) => {
    setSubmitting(true);
    try {
      const res = await api.setup.initAdmin(values.username, values.password);
      setSetupToken(res.setupToken);
      setTotpSetup(res.totpSetup);
      setStep(1);
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '初始化失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegisterPasskey = async () => {
    if (!setupToken) return;
    setPasskeyLoading(true);
    try {
      const options = await api.setup.getPasskeyOptions(setupToken);
      const attestation = await startRegistration({ optionsJSON: options });
      const saved = await api.setup.registerPasskey(
        setupToken,
        passkeyLabel.trim() || getBrowserDeviceName(),
        JSON.stringify(attestation),
      );
      setBoundPasskeys((prev) => [...prev, { id: saved.id, label: saved.label }]);
      message.success(`已绑定 Passkey: ${saved.label}`);
    } catch (err) {
      message.error(err instanceof Error ? err.message : 'Passkey 注册已取消或失败');
    } finally {
      setPasskeyLoading(false);
    }
  };

  const handleBindTotp = async () => {
    if (!setupToken || !totpCode.trim()) return;
    setTotpLoading(true);
    try {
      await api.setup.bindTotp(setupToken, totpCode.trim());
      setTotpBound(true);
      message.success('TOTP 动态验证码已绑定');
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '验证码校验失败');
    } finally {
      setTotpLoading(false);
    }
  };

  const handleCompleteSetup = async () => {
    if (!setupToken) return;
    setSubmitting(true);
    try {
      const res = await api.setup.complete(setupToken, getBrowserDeviceName());
      setRecoveryCodes(res.recoveryCodes);
      setPendingToken(res.accessToken);
      setStep(2);
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '完成初始化失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyRecoveryCodes = async () => {
    await navigator.clipboard.writeText(recoveryCodes.join('\n'));
    message.success('恢复码已复制到剪贴板');
  };

  const handleDownloadRecoveryCodes = () => {
    const content = [
      'Cloud Server Manager - 应急恢复码 (每个仅可使用一次)',
      '请妥善离线保存，勿泄露给他人。',
      '',
      ...recoveryCodes,
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'csm-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleEnterConsole = async () => {
    if (pendingToken) {
      setAccessToken(pendingToken);
    }
    await refreshStatus();
  };

  const hasAny2FA = totpBound || boundPasskeys.length > 0;

  return (
    <div className="auth-page-shell">
      <Card style={{ width: '100%', maxWidth: 760 }} title="Cloud Server Manager · 初始化向导">
        <Steps
          current={step}
          style={{ marginBottom: 28 }}
          items={[
            { title: '创建管理员账号', icon: <LockOutlined /> },
            { title: '绑定二次验证 (2FA)', icon: <SafetyCertificateOutlined /> },
            { title: '保存应急恢复码', icon: <CheckCircleOutlined /> },
          ]}
        />

        {step === 0 && (
          <Form layout="vertical" onFinish={handleStep1Submit} autoComplete="off">
            <Form.Item
              name="username"
              label="管理员用户名"
              rules={[
                { required: true, message: '请输入用户名' },
                { min: 3, max: 32, message: '用户名长度需为 3~32 位' },
                { pattern: /^[a-zA-Z0-9_.-]+$/, message: '仅允许字母、数字、_、.、-' },
              ]}
            >
              <Input prefix={<UserOutlined />} placeholder="例如 admin" size="large" />
            </Form.Item>

            <Form.Item
              name="password"
              label="主密码（至少 10 位）"
              rules={[
                { required: true, message: '请输入主密码' },
                { min: 10, message: '主密码长度至少 10 位' },
              ]}
            >
              <Input.Password prefix={<LockOutlined />} placeholder="输入高强度主密码" size="large" />
            </Form.Item>

            <Form.Item
              name="confirmPassword"
              label="确认主密码"
              dependencies={['password']}
              rules={[
                { required: true, message: '请再次输入主密码' },
                ({ getFieldValue }) => ({
                  validator(_, value) {
                    if (!value || getFieldValue('password') === value) {
                      return Promise.resolve();
                    }
                    return Promise.reject(new Error('两次输入的主密码不一致'));
                  },
                }),
              ]}
            >
              <Input.Password prefix={<LockOutlined />} placeholder="再次输入主密码" size="large" />
            </Form.Item>

            <Button type="primary" htmlType="submit" size="large" loading={submitting} block>
              下一步
            </Button>
          </Form>
        )}

        {step === 1 && (
          <Space orientation="vertical" size="large" style={{ width: '100%' }}>
            <Row gutter={[16, 16]}>
              <Col xs={24} md={12}>
                <Card
                  size="small"
                  title={
                    <Space>
                      <KeyOutlined />
                      <span>Passkey 通行密钥</span>
                    </Space>
                  }
                  extra={
                    boundPasskeys.length > 0 ? <Tag color="success">已绑定 {boundPasskeys.length} 把</Tag> : null
                  }
                >
                  <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
                    <Input
                      value={passkeyLabel}
                      onChange={(e) => setPasskeyLabel(e.target.value)}
                      placeholder="设备名称（如 MacBook Touch ID）"
                    />
                    <Button
                      type="primary"
                      icon={<KeyOutlined />}
                      loading={passkeyLoading}
                      onClick={handleRegisterPasskey}
                      block
                    >
                      注册当前设备 Passkey
                    </Button>
                    {boundPasskeys.length > 0 && (
                      <Space wrap>
                        {boundPasskeys.map((pk) => (
                          <Tag key={pk.id} color="processing">
                            {pk.label}
                          </Tag>
                        ))}
                      </Space>
                    )}
                  </Space>
                </Card>
              </Col>

              <Col xs={24} md={12}>
                <Card
                  size="small"
                  title={
                    <Space>
                      <SafetyOutlined />
                      <span>TOTP 动态验证器</span>
                    </Space>
                  }
                  extra={totpBound ? <Tag color="success">已绑定</Tag> : null}
                >
                  {totpSetup && (
                    <Space orientation="vertical" size="small" style={{ width: '100%', alignItems: 'center' }}>
                      <QRCode value={totpSetup.otpAuthUri} size={148} bgColor="#ffffff" color="#000000" />
                      <Typography.Text copyable code style={{ fontSize: 12 }}>
                        {totpSetup.secret}
                      </Typography.Text>
                      <Space.Compact style={{ width: '100%', marginTop: 4 }}>
                        <Input
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                          placeholder="输入 6 位动态码"
                          maxLength={6}
                          disabled={totpBound}
                        />
                        <Button
                          type="primary"
                          loading={totpLoading}
                          disabled={totpBound || totpCode.trim().length !== 6}
                          onClick={handleBindTotp}
                        >
                          {totpBound ? '已验证' : '验证绑定'}
                        </Button>
                      </Space.Compact>
                    </Space>
                  )}
                </Card>
              </Col>
            </Row>

            <Divider style={{ margin: '8px 0' }} />

            <Button
              type="primary"
              size="large"
              disabled={!hasAny2FA}
              loading={submitting}
              onClick={handleCompleteSetup}
              block
            >
              完成初始化并生成应急恢复码
            </Button>
          </Space>
        )}

        {step === 2 && (
          <Space orientation="vertical" size="large" style={{ width: '100%' }}>
            <Alert
              type="success"
              showIcon
              title="初始化完成！以下 8 个应急恢复码仅展示这一次"
              description="当你的 Passkey 设备丢失或验证器不可用时，可使用任意一个恢复码（用后即失效）登录。"
            />

            <div className="recovery-code-grid">
              {recoveryCodes.map((code) => (
                <div key={code} className="recovery-code-item">
                  {code}
                </div>
              ))}
            </div>

            <Space>
              <Button icon={<CopyOutlined />} onClick={() => void handleCopyRecoveryCodes()}>
                复制全部
              </Button>
              <Button icon={<DownloadOutlined />} onClick={handleDownloadRecoveryCodes}>
                下载为 .txt
              </Button>
            </Space>

            <Checkbox checked={confirmedSaved} onChange={(e) => setConfirmedSaved(e.target.checked)}>
              我已将上述应急恢复码妥善保存在安全的地方
            </Checkbox>

            <Button type="primary" size="large" disabled={!confirmedSaved} onClick={() => void handleEnterConsole()} block>
              进入管理控制台
            </Button>
          </Space>
        )}
      </Card>
    </div>
  );
};

import React, { useState } from 'react';
import {
  ArrowLeftOutlined,
  KeyOutlined,
  LockOutlined,
  SafetyOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { startAuthentication } from '@simplewebauthn/browser';
import {
  App as AntdApp,
  Button,
  Form,
  Input,
  Space,
  Tabs,
  Typography,
} from 'antd';
import { api } from '../api/endpoints';
import { ApiError, setAccessToken } from '../api/http';
import { AuthShell } from '../components/AuthShell';
import { useSystem } from '../context/SystemContext';
import type { LoginStep1Response } from '../types/api';
import { getBrowserDeviceName } from '../utils/format';

export const LoginPage: React.FC = () => {
  const { refreshStatus } = useSystem();
  const { message } = AntdApp.useApp();

  const [step1Data, setStep1Data] = useState<LoginStep1Response | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [totpError, setTotpError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const resetToStep1 = () => {
    setStep1Data(null);
    setTotpCode('');
    setTotpError(null);
  };

  const handleStep1 = async (values: { username: string; password: string }) => {
    setLoading(true);
    try {
      const res = await api.auth.loginStep1(values.username, values.password);
      setTotpCode('');
      setTotpError(null);
      setStep1Data(res);
    } catch (err) {
      message.error(err instanceof ApiError ? err.message : '用户名或密码错误');
    } finally {
      setLoading(false);
    }
  };

  const handlePasskeyAuth = async () => {
    if (!step1Data?.passkeyOptions) return;
    setLoading(true);
    try {
      const assertion = await startAuthentication({ optionsJSON: step1Data.passkeyOptions });
      const res = await api.auth.loginStep2Passkey({
        preAuthToken: step1Data.preAuthToken,
        credentialJson: JSON.stringify(assertion),
        deviceName: getBrowserDeviceName(),
      });
      setAccessToken(res.accessToken);
      message.success('登录成功');
      await refreshStatus();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'PRE_AUTH_EXPIRED') {
        resetToStep1();
      }
      message.error(err instanceof Error ? err.message : 'Passkey 验证失败或已取消');
    } finally {
      setLoading(false);
    }
  };

  const handleTotpOrRecovery = async (values: { code?: string; recoveryCode?: string }) => {
    if (!step1Data) return;
    setLoading(true);
    try {
      const res = await api.auth.loginStep2Totp({
        preAuthToken: step1Data.preAuthToken,
        code: values.code,
        recoveryCode: values.recoveryCode,
        deviceName: getBrowserDeviceName(),
      });
      setAccessToken(res.accessToken);
      message.success('登录成功');
      await refreshStatus();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'PRE_AUTH_EXPIRED') {
        resetToStep1();
      }
      message.error(err instanceof ApiError ? err.message : '二次验证失败');
    } finally {
      setLoading(false);
    }
  };

  const handleTotpSubmit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(totpCode)) {
      setTotpError('请输入完整的 6 位数字验证码');
      return;
    }
    setTotpError(null);
    void handleTotpOrRecovery({ code: totpCode });
  };

  const tabItems = [];
  if (step1Data && step1Data.passkeyCount > 0) {
    tabItems.push({
      key: 'passkey',
      label: (
        <span>
          <KeyOutlined /> Passkey
        </span>
      ),
      children: (
        <div className="auth-passkey-box">
          <div className="auth-passkey-icon" aria-hidden="true">
            <KeyOutlined />
          </div>
          <p className="auth-passkey-desc">检测到 {step1Data.passkeyCount} 把已绑定 Passkey</p>
          <Button
            type="primary"
            size="large"
            icon={<KeyOutlined />}
            loading={loading}
            onClick={handlePasskeyAuth}
            block
          >
            使用 Passkey 登录
          </Button>
        </div>
      ),
    });
  }

  if (step1Data?.totpEnabled) {
    tabItems.push({
      key: 'totp',
      label: (
        <span>
          <SafetyOutlined /> TOTP 验证码
        </span>
      ),
      children: (
        <form onSubmit={handleTotpSubmit} style={{ paddingTop: 6 }}>
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <div style={{ textAlign: 'center' }}>
              <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                6 位动态验证码
              </Typography.Text>
            </div>
            <div className="auth-otp-wrap">
              <Input.OTP
                length={6}
                size="large"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                formatter={(v) => v.replace(/\D/g, '')}
                value={totpCode}
                onInput={(cells) => {
                  setTotpCode(cells.join(''));
                  if (totpError) setTotpError(null);
                }}
                status={totpError ? 'error' : undefined}
              />
            </div>
            {totpError && (
              <div style={{ textAlign: 'center' }}>
                <Typography.Text type="danger" style={{ fontSize: 12 }}>
                  {totpError}
                </Typography.Text>
              </div>
            )}
            <Button
              type="primary"
              htmlType="submit"
              size="large"
              loading={loading}
              disabled={totpCode.length !== 6}
              block
            >
              登录
            </Button>
          </Space>
        </form>
      ),
    });
  }

  tabItems.push({
    key: 'recovery',
    label: '应急恢复码',
    children: (
      <Form
        layout="vertical"
        onFinish={(v) => void handleTotpOrRecovery({ recoveryCode: v.recoveryCode })}
        style={{ paddingTop: 8 }}
      >
        <Form.Item name="recoveryCode" rules={[{ required: true, message: '请输入应急恢复码' }]}>
          <Input size="large" className="auth-mono-input" placeholder="应急恢复码 (XXXX-XXXX-XXXX)" />
        </Form.Item>
        <Button type="primary" htmlType="submit" size="large" loading={loading} block>
          登录
        </Button>
      </Form>
    ),
  });

  return (
    <AuthShell maxWidth={400}>
      {!step1Data ? (
        <Form layout="vertical" onFinish={handleStep1}>
          <Form.Item name="username" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input
              prefix={<UserOutlined />}
              size="large"
              placeholder="用户名"
              autoComplete="username"
              autoFocus
            />
          </Form.Item>
          <Form.Item
            name="password"
            rules={[{ required: true, message: '请输入密码' }]}
            style={{ marginBottom: 22 }}
          >
            <Input.Password
              prefix={<LockOutlined />}
              size="large"
              placeholder="密码"
              autoComplete="current-password"
            />
          </Form.Item>
          <Button type="primary" htmlType="submit" size="large" loading={loading} block>
            登录
          </Button>
        </Form>
      ) : (
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          <Tabs centered defaultActiveKey={tabItems[0]?.key} items={tabItems} />
          <div style={{ textAlign: 'center' }}>
            <Button type="link" icon={<ArrowLeftOutlined />} onClick={resetToStep1}>
              返回重新输入账号密码
            </Button>
          </div>
        </Space>
      )}
    </AuthShell>
  );
};

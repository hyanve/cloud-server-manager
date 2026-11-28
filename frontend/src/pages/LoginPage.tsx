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
  Card,
  Form,
  Input,
  Space,
  Tabs,
  Typography,
} from 'antd';
import { api } from '../api/endpoints';
import { ApiError, setAccessToken } from '../api/http';
import { useSystem } from '../context/SystemContext';
import type { LoginStep1Response } from '../types/api';
import { getBrowserDeviceName } from '../utils/format';

export const LoginPage: React.FC = () => {
  const { refreshStatus } = useSystem();
  const { message } = AntdApp.useApp();

  const [step1Data, setStep1Data] = useState<LoginStep1Response | null>(null);
  const [loading, setLoading] = useState(false);

  const handleStep1 = async (values: { username: string; password: string }) => {
    setLoading(true);
    try {
      const res = await api.auth.loginStep1(values.username, values.password);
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
        setStep1Data(null);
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
        setStep1Data(null);
      }
      message.error(err instanceof ApiError ? err.message : '二次验证失败');
    } finally {
      setLoading(false);
    }
  };

  const tabItems = [];
  if (step1Data && step1Data.passkeyCount > 0) {
    tabItems.push({
      key: 'passkey',
      label: (
        <span>
          <KeyOutlined /> Passkey 验证
        </span>
      ),
      children: (
        <Space orientation="vertical" size="middle" style={{ width: '100%', paddingTop: 8 }}>
          <Typography.Text type="secondary">
            检测到 {step1Data.passkeyCount} 把已绑定 Passkey
          </Typography.Text>
          <Button type="primary" size="large" icon={<KeyOutlined />} loading={loading} onClick={handlePasskeyAuth} block>
            使用 Passkey 登录
          </Button>
        </Space>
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
        <Form layout="vertical" onFinish={(v) => void handleTotpOrRecovery({ code: v.code })} style={{ paddingTop: 8 }}>
          <Form.Item
            name="code"
            label="6 位动态验证码"
            rules={[{ required: true, pattern: /^\d{6}$/, message: '请输入 6 位数字验证码' }]}
          >
            <Input size="large" maxLength={6} placeholder="000000" autoFocus />
          </Form.Item>
          <Button type="primary" htmlType="submit" size="large" loading={loading} block>
            登录
          </Button>
        </Form>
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
        <Form.Item
          name="recoveryCode"
          label="一次性恢复码"
          rules={[{ required: true, message: '请输入应急恢复码' }]}
        >
          <Input size="large" placeholder="XXXX-XXXX-XXXX" />
        </Form.Item>
        <Button type="primary" htmlType="submit" size="large" loading={loading} block>
          登录
        </Button>
      </Form>
    ),
  });

  return (
    <div className="auth-page-shell" style={{ width: '100%' }}>
      <Card style={{ width: '100%', maxWidth: 440 }} title="Cloud Server Manager · 登录">
        <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
          {!step1Data ? (
            <Form layout="vertical" onFinish={handleStep1}>
              <Form.Item name="username" rules={[{ required: true, message: '请输入用户名' }]}>
                <Input prefix={<UserOutlined />} size="large" placeholder="用户名" autoComplete="username" />
              </Form.Item>
              <Form.Item name="password" rules={[{ required: true, message: '请输入密码' }]}>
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
              <Tabs defaultActiveKey={tabItems[0]?.key} items={tabItems} />
              <Button
                type="link"
                icon={<ArrowLeftOutlined />}
                onClick={() => setStep1Data(null)}
                style={{ paddingInline: 0 }}
              >
                返回重新输入账号密码
              </Button>
            </Space>
          )}
        </Space>
      </Card>
    </div>
  );
};

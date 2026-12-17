import React, { useState } from 'react';
import {
  AuditOutlined,
  CloudOutlined,
  CloudServerOutlined,
  DashboardOutlined,
  DesktopOutlined,
  GlobalOutlined,
  KeyOutlined,
  LockOutlined,
  LogoutOutlined,
  MoonOutlined,
  SafetyCertificateOutlined,
  SafetyOutlined,
  SunOutlined,
  UserOutlined,
} from '@ant-design/icons';
import {
  App as AntdApp,
  Button,
  Dropdown,
  Layout,
  Menu,
  Popconfirm,
  Space,
  Switch,
  theme,
} from 'antd';
import type { MenuProps } from 'antd';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useSystem } from '../context/SystemContext';

const { Header, Sider, Content } = Layout;

export const ConsoleLayout: React.FC = () => {
  const { status, darkMode, setDarkMode, logout, lockVault } = useSystem();
  const { message } = AntdApp.useApp();
  const { token } = theme.useToken();
  const location = useLocation();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(false);
  const isTerminalRoute = location.pathname === '/terminal';

  const menuItems: MenuProps['items'] = [
    {
      key: '/',
      icon: <DashboardOutlined />,
      label: '总览',
    },
    {
      key: '/accounts',
      icon: <CloudOutlined />,
      label: '云账号',
    },
    {
      key: '/servers',
      icon: <CloudServerOutlined />,
      label: '云服务器',
    },
    {
      key: '/security-groups',
      icon: <SafetyCertificateOutlined />,
      label: '安全组',
    },
    {
      key: '/proxies',
      icon: <GlobalOutlined />,
      label: '代理节点',
    },
    {
      key: '/terminal',
      icon: <DesktopOutlined />,
      label: 'Web 终端',
    },
    {
      key: '/ssh-credentials',
      icon: <KeyOutlined />,
      label: 'SSH 凭证',
    },
    {
      type: 'divider',
    },
    {
      key: '/settings/security',
      icon: <SafetyOutlined />,
      label: '安全中心',
    },
    {
      key: '/settings/audit',
      icon: <AuditOutlined />,
      label: '操作审计',
    },
  ];

  const handleLockVault = async () => {
    await lockVault();
    message.success('已锁定');
  };

  const handleLogout = async () => {
    await logout();
    message.info('已退出登录');
  };

  const userMenuItems: MenuProps['items'] = [
    {
      key: 'security',
      icon: <SafetyOutlined />,
      label: '安全中心',
      onClick: () => navigate('/settings/security'),
    },
    {
      type: 'divider',
    },
    {
      key: 'logout',
      icon: <LogoutOutlined />,
      label: '退出登录',
      danger: true,
      onClick: handleLogout,
    },
  ];

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider
        collapsible
        collapsed={collapsed}
        onCollapse={setCollapsed}
        width={220}
        theme={darkMode ? 'dark' : 'light'}
        style={{
          background: token.colorBgContainer,
          borderInlineEnd: `1px solid ${token.colorBorderSecondary}`,
          position: 'sticky',
          top: 0,
          bottom: 0,
          insetInlineStart: 0,
          height: '100vh',
          alignSelf: 'flex-start',
          overflow: 'auto',
          scrollbarWidth: 'thin',
        }}
      >
        <div
          style={{
            height: 56,
            position: 'sticky',
            top: 0,
            zIndex: 1,
            background: token.colorBgContainer,
            display: 'flex',
            alignItems: 'center',
            justifyContent: collapsed ? 'center' : 'flex-start',
            paddingInline: collapsed ? 0 : 20,
            fontWeight: 700,
            fontSize: 15,
            color: token.colorText,
            borderBottom: `1px solid ${token.colorBorderSecondary}`,
            whiteSpace: 'nowrap',
            overflow: 'hidden',
          }}
        >
          <CloudServerOutlined style={{ fontSize: 18, color: token.colorPrimary, marginRight: collapsed ? 0 : 10 }} />
          {!collapsed && <span>Cloud Manager</span>}
        </div>
        <Menu
          mode="inline"
          theme={darkMode ? 'dark' : 'light'}
          selectedKeys={[location.pathname]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
          style={{ background: 'transparent', borderInlineEnd: 0, paddingTop: 8, paddingBottom: 56 }}
        />
      </Sider>

      <Layout style={{ minWidth: 0 }}>
        <Header
          style={{
            height: 56,
            lineHeight: 'normal',
            position: 'sticky',
            top: 0,
            zIndex: 10,
            paddingInline: 24,
            background: token.colorBgContainer,
            borderBottom: `1px solid ${token.colorBorderSecondary}`,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'flex-end',
          }}
        >
          <Space size="middle" align="center">
            <Popconfirm
              title="确认锁定当前会话？"
              description="锁定后需要重新验证登录。"
              okText="锁定"
              cancelText="取消"
              onConfirm={handleLockVault}
            >
              <Button icon={<LockOutlined />} size="small" style={{ display: 'inline-flex', alignItems: 'center' }}>
                锁定
              </Button>
            </Popconfirm>

            <Switch
              size="small"
              checked={darkMode}
              onChange={setDarkMode}
              checkedChildren={<MoonOutlined />}
              unCheckedChildren={<SunOutlined />}
              aria-label="切换暗黑模式"
            />

            <Dropdown menu={{ items: userMenuItems }} placement="bottomRight">
              <Button
                type="text"
                size="small"
                icon={<UserOutlined />}
                style={{ display: 'inline-flex', alignItems: 'center' }}
              >
                {status?.user?.username ?? 'Admin'}
              </Button>
            </Dropdown>
          </Space>
        </Header>

        <Content
          style={
            isTerminalRoute
              ? {
                  padding: 0,
                  display: 'flex',
                  flexDirection: 'column',
                  height: 'calc(100vh - 56px)',
                  overflow: 'hidden',
                }
              : { padding: 24 }
          }
        >
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  );
};

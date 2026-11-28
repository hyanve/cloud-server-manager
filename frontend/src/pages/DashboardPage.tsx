import React, { useEffect, useState } from 'react';
import {
  CloudOutlined,
  CloudServerOutlined,
  DesktopOutlined,
  GlobalOutlined,
  KeyOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons';
import { Button, Card, Col, Row, Space, Statistic, Table, Tag, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/endpoints';
import { IpWithFlag } from '../components/IpWithFlag';
import type { AuditLogItem } from '../types/api';
import { formatAuditTarget, getAuditActionMeta } from '../utils/auditDict';
import { formatTimestamp } from '../utils/format';

export const DashboardPage: React.FC = () => {
  const [counts, setCounts] = useState({
    accounts: 0,
    servers: 0,
    securityGroups: 0,
    proxies: 0,
    sshCredentials: 0,
    passkeys: 0,
  });
  const [recentLogs, setRecentLogs] = useState<AuditLogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  useEffect(() => {
    Promise.all([
      api.security.getOverview(),
      api.accounts.list(),
      api.servers.list(),
      api.securityGroups.list(),
      api.proxies.list(),
      api.sshCredentials.list(),
      api.audit.listLogs(1, 8),
    ])
      .then(([ov, accs, srvs, sgs, prxs, creds, auditPage]) => {
        setCounts({
          accounts: accs.length,
          servers: srvs.length,
          securityGroups: sgs.length,
          proxies: prxs.length,
          sshCredentials: creds.length,
          passkeys: ov.passkeyCount,
        });
        setRecentLogs(auditPage.items);
      })
      .finally(() => setLoading(false));
  }, []);

  const recentColumns: ColumnsType<AuditLogItem> = [
    {
      title: '时间',
      dataIndex: 'createdAt',
      width: 175,
      render: (v: number) => formatTimestamp(v),
    },
    {
      title: '动作',
      dataIndex: 'action',
      width: 165,
      render: (val: string) => {
        const meta = getAuditActionMeta(val);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '目标',
      ellipsis: true,
      render: (_, record) => formatAuditTarget(record.targetType, record.targetId),
    },
    {
      title: '来源 IP',
      width: 185,
      render: (_, record) => <IpWithFlag ip={record.clientIp} countryCode={record.countryCode} />,
    },
  ];

  return (
    <Space orientation="vertical" size="large" style={{ width: '100%' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
        <Typography.Title level={4} style={{ margin: 0 }}>
          总览
        </Typography.Title>
        <Space wrap>
          <Button icon={<CloudServerOutlined />} onClick={() => navigate('/servers')}>
            云服务器
          </Button>
          <Button icon={<SafetyCertificateOutlined />} onClick={() => navigate('/security-groups')}>
            安全组
          </Button>
          <Button type="primary" icon={<DesktopOutlined />} onClick={() => navigate('/terminal')}>
            Web 终端
          </Button>
        </Space>
      </div>

      <Row gutter={[16, 16]}>
        <Col xs={12} sm={8} lg={4}>
          <Card loading={loading} hoverable onClick={() => navigate('/accounts')}>
            <Statistic title="云账号" value={counts.accounts} prefix={<CloudOutlined />} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card loading={loading} hoverable onClick={() => navigate('/servers')}>
            <Statistic title="云服务器" value={counts.servers} prefix={<CloudServerOutlined />} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card loading={loading} hoverable onClick={() => navigate('/security-groups')}>
            <Statistic title="安全组" value={counts.securityGroups} prefix={<SafetyCertificateOutlined />} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card loading={loading} hoverable onClick={() => navigate('/proxies')}>
            <Statistic title="代理节点" value={counts.proxies} prefix={<GlobalOutlined />} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card loading={loading} hoverable onClick={() => navigate('/ssh-credentials')}>
            <Statistic title="SSH 凭证" value={counts.sshCredentials} prefix={<KeyOutlined />} />
          </Card>
        </Col>
        <Col xs={12} sm={8} lg={4}>
          <Card loading={loading} hoverable onClick={() => navigate('/settings/security')}>
            <Statistic title="Passkey" value={counts.passkeys} prefix={<KeyOutlined />} />
          </Card>
        </Col>
      </Row>

      <Card
        title="最近操作"
        extra={
          <Button type="link" onClick={() => navigate('/settings/audit')} style={{ paddingInline: 0 }}>
            查看全部
          </Button>
        }
      >
        <Table
          rowKey="id"
          size="small"
          loading={loading}
          columns={recentColumns}
          dataSource={recentLogs}
          pagination={false}
        />
      </Card>
    </Space>
  );
};

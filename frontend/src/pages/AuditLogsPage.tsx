import React, { useCallback, useEffect, useState } from 'react';
import { ReloadOutlined } from '@ant-design/icons';
import { Button, Card, Select, Space, Table, Tag, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { api } from '../api/endpoints';
import { IpWithFlag } from '../components/IpWithFlag';
import type { AuditLogItem } from '../types/api';
import { AUDIT_ACTION_OPTIONS, formatAuditTarget, getAuditActionMeta } from '../utils/auditDict';
import { formatTimestamp } from '../utils/format';

export const AuditLogsPage: React.FC = () => {
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [action, setAction] = useState('');
  const [loading, setLoading] = useState(false);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.audit.listLogs(page, size, action || undefined);
      setItems(res.items);
      setTotal(res.total);
    } finally {
      setLoading(false);
    }
  }, [page, size, action]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const columns: ColumnsType<AuditLogItem> = [
    {
      title: '时间',
      dataIndex: 'createdAt',
      width: 180,
      render: (val: number) => formatTimestamp(val),
    },
    {
      title: '动作',
      dataIndex: 'action',
      width: 180,
      render: (val: string) => {
        const meta = getAuditActionMeta(val);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '目标',
      width: 240,
      ellipsis: true,
      render: (_, record) => formatAuditTarget(record.targetType, record.targetId),
    },
    {
      title: '来源 IP',
      width: 190,
      render: (_, record) => <IpWithFlag ip={record.clientIp} countryCode={record.countryCode} />,
    },
    {
      title: '详情',
      dataIndex: 'detailJson',
      render: (val: string | null) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {val || '{}'}
        </Typography.Text>
      ),
    },
  ];

  return (
    <Card
      title="操作审计日志"
      extra={
        <Space>
          <Select
            showSearch
            optionFilterProp="label"
            style={{ width: 220 }}
            value={action}
            options={AUDIT_ACTION_OPTIONS}
            onChange={(val) => {
              setPage(1);
              setAction(val);
            }}
          />
          <Button icon={<ReloadOutlined />} onClick={() => void loadLogs()}>
            刷新
          </Button>
        </Space>
      }
    >
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={items}
        pagination={{
          current: page,
          pageSize: size,
          total,
          showSizeChanger: true,
          onChange: (nextPage, nextSize) => {
            setPage(nextPage);
            setSize(nextSize);
          },
        }}
      />
    </Card>
  );
};

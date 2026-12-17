import React, { useCallback, useEffect, useState } from 'react';
import { CopyOutlined, EyeOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons';
import {
  App as AntdApp,
  Button,
  Card,
  DatePicker,
  Descriptions,
  Input,
  Modal,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { api } from '../api/endpoints';
import { IpWithFlag } from '../components/IpWithFlag';
import type { AuditLogItem } from '../types/api';
import {
  AUDIT_ACTION_OPTIONS,
  AUDIT_TARGET_TYPE_OPTIONS,
  getAuditActionMeta,
  getAuditTargetTypeLabel,
} from '../utils/auditDict';
import { formatTimestamp } from '../utils/format';

type RangeValue = React.ComponentProps<typeof DatePicker.RangePicker>['value'];

function formatPrettyJson(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '{}') return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      Object.keys(parsed as Record<string, unknown>).length === 0
    ) {
      return null;
    }
    return JSON.stringify(parsed, null, 2);
  } catch {
    return trimmed;
  }
}

export const AuditLogsPage: React.FC = () => {
  const { message } = AntdApp.useApp();

  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);

  const [action, setAction] = useState('');
  const [targetType, setTargetType] = useState('');
  const [ipInput, setIpInput] = useState('');
  const [clientIp, setClientIp] = useState('');
  const [keywordInput, setKeywordInput] = useState('');
  const [keyword, setKeyword] = useState('');
  const [dateRange, setDateRange] = useState<RangeValue>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  const [loading, setLoading] = useState(false);
  const [detailItem, setDetailItem] = useState<AuditLogItem | null>(null);

  const startTime = dateRange?.[0]?.valueOf();
  const endTime = dateRange?.[1]?.valueOf();

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.audit.listLogs(page, size, {
        action: action || undefined,
        targetType: targetType || undefined,
        clientIp: clientIp || undefined,
        keyword: keyword || undefined,
        startTime,
        endTime,
      });
      setItems(res.items);
      setTotal(res.total);
    } finally {
      setLoading(false);
    }
  }, [page, size, action, targetType, clientIp, keyword, startTime, endTime, refreshTick]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const handleSearch = () => {
    setClientIp(ipInput.trim());
    setKeyword(keywordInput.trim());
    setPage(1);
    setRefreshTick((t) => t + 1);
  };

  const handleReset = () => {
    setAction('');
    setTargetType('');
    setIpInput('');
    setClientIp('');
    setKeywordInput('');
    setKeyword('');
    setDateRange(null);
    setPage(1);
    setRefreshTick((t) => t + 1);
  };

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
      width: 190,
      render: (val: string) => {
        const meta = getAuditActionMeta(val);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '类型',
      dataIndex: 'targetType',
      width: 140,
      render: (val: string | null) => (val ? <Tag>{getAuditTargetTypeLabel(val)}</Tag> : '-'),
    },
    {
      title: '来源 IP',
      width: 210,
      render: (_, record) => <IpWithFlag ip={record.clientIp} countryCode={record.countryCode} />,
    },
    {
      title: '操作',
      width: 100,
      render: (_, record) => (
        <Button size="small" icon={<EyeOutlined />} onClick={() => setDetailItem(record)}>
          详情
        </Button>
      ),
    },
  ];

  const detailMeta = detailItem ? getAuditActionMeta(detailItem.action) : null;
  const prettyDetailJson = detailItem ? formatPrettyJson(detailItem.detailJson) : null;

  return (
    <Card
      title="操作审计日志"
      extra={
        <Button icon={<ReloadOutlined />} onClick={() => void loadLogs()}>
          刷新
        </Button>
      }
    >
      <Space wrap size={[8, 8]} style={{ marginBottom: 16 }}>
        <Select
          showSearch
          allowClear
          optionFilterProp="label"
          style={{ width: 200 }}
          placeholder="全部操作"
          value={action || undefined}
          options={AUDIT_ACTION_OPTIONS}
          onChange={(val) => {
            setPage(1);
            setAction(val ?? '');
          }}
        />
        <Select
          showSearch
          allowClear
          optionFilterProp="label"
          style={{ width: 150 }}
          placeholder="全部类型"
          value={targetType || undefined}
          options={AUDIT_TARGET_TYPE_OPTIONS}
          onChange={(val) => {
            setPage(1);
            setTargetType(val ?? '');
          }}
        />
        <Input
          allowClear
          style={{ width: 200 }}
          placeholder="来源 IP（模糊搜索）"
          value={ipInput}
          onChange={(e) => {
            const val = e.target.value;
            setIpInput(val);
            if (val === '') {
              setClientIp('');
              setPage(1);
            }
          }}
          onPressEnter={handleSearch}
        />
        <Input
          allowClear
          style={{ width: 210 }}
          placeholder="目标 ID / 详情关键词"
          value={keywordInput}
          onChange={(e) => {
            const val = e.target.value;
            setKeywordInput(val);
            if (val === '') {
              setKeyword('');
              setPage(1);
            }
          }}
          onPressEnter={handleSearch}
        />
        <DatePicker.RangePicker
          showTime
          allowClear
          placeholder={['开始时间', '结束时间']}
          value={dateRange}
          onChange={(val) => {
            setDateRange(val);
            setPage(1);
          }}
        />
        <Button type="primary" icon={<SearchOutlined />} onClick={handleSearch}>
          查询
        </Button>
        <Button onClick={handleReset}>重置</Button>
      </Space>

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
          showTotal: (t) => `共 ${t} 条`,
          onChange: (nextPage, nextSize) => {
            setPage(nextPage);
            setSize(nextSize);
          },
        }}
      />

      <Modal
        title="审计日志详情"
        open={Boolean(detailItem)}
        onCancel={() => setDetailItem(null)}
        footer={[
          <Button key="close" onClick={() => setDetailItem(null)}>
            关闭
          </Button>,
        ]}
        width={640}
        destroyOnHidden
      >
        {detailItem && detailMeta && (
          <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
            <Descriptions bordered column={1} size="small" styles={{ label: { width: 100 } }}>
              <Descriptions.Item label="日志 ID">#{detailItem.id}</Descriptions.Item>
              <Descriptions.Item label="操作时间">{formatTimestamp(detailItem.createdAt)}</Descriptions.Item>
              <Descriptions.Item label="操作动作">
                <Space size={8}>
                  <Tag color={detailMeta.color}>{detailMeta.label}</Tag>
                  <Typography.Text type="secondary" code>
                    {detailItem.action}
                  </Typography.Text>
                </Space>
              </Descriptions.Item>
              <Descriptions.Item label="类型">
                {detailItem.targetType ? (
                  <Space size={8}>
                    <Tag>{getAuditTargetTypeLabel(detailItem.targetType)}</Tag>
                    <Typography.Text type="secondary" code>
                      {detailItem.targetType}
                    </Typography.Text>
                  </Space>
                ) : (
                  '-'
                )}
              </Descriptions.Item>
              <Descriptions.Item label="目标">
                {detailItem.targetId ? (
                  <Typography.Text code copyable>
                    {detailItem.targetId}
                  </Typography.Text>
                ) : (
                  '-'
                )}
              </Descriptions.Item>
              <Descriptions.Item label="来源 IP">
                <IpWithFlag ip={detailItem.clientIp} countryCode={detailItem.countryCode} />
              </Descriptions.Item>
            </Descriptions>

            <div>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 8,
                }}
              >
                <Typography.Text strong>详情数据</Typography.Text>
                {prettyDetailJson && (
                  <Button
                    size="small"
                    icon={<CopyOutlined />}
                    onClick={async () => {
                      await navigator.clipboard.writeText(prettyDetailJson);
                      message.success('已复制详情 JSON');
                    }}
                  >
                    复制 JSON
                  </Button>
                )}
              </div>
              {prettyDetailJson ? (
                <pre
                  style={{
                    margin: 0,
                    maxHeight: 320,
                    overflow: 'auto',
                    padding: 12,
                    borderRadius: 6,
                    background: 'rgba(128, 128, 128, 0.08)',
                    fontSize: 12,
                    lineHeight: 1.5,
                    whiteSpace: 'pre-wrap',
                    wordBreak: 'break-all',
                  }}
                >
                  {prettyDetailJson}
                </pre>
              ) : (
                <Typography.Text type="secondary">无附加详情数据</Typography.Text>
              )}
            </div>
          </Space>
        )}
      </Modal>
    </Card>
  );
};

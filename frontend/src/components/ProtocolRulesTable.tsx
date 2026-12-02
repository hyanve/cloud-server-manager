import React from 'react';
import { DeleteOutlined, PlusOutlined } from '@ant-design/icons';
import { Button, Input, Select, Table, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';

export interface ProtocolRuleRow {
  key: string;
  protocol: string;
  ports: string;
}

const BASE_PROTOCOL_OPTIONS = [
  { label: 'TCP', value: 'tcp' },
  { label: 'UDP', value: 'udp' },
  { label: 'ICMP', value: 'icmp' },
  { label: 'ICMPv6', value: 'icmpv6' },
  { label: 'ALL', value: 'all' },
];

const EXTENDED_NGFW_PROTOCOLS = [
  { label: 'ESP', value: 'esp' },
  { label: 'AH', value: 'ah' },
  { label: 'SCTP', value: 'sctp' },
  { label: 'IPIP', value: 'ipip' },
];

let rowSeq = 0;

export function createProtocolRow(protocol = 'tcp', ports = ''): ProtocolRuleRow {
  rowSeq += 1;
  return {
    key: `proto-row-${rowSeq}`,
    protocol: protocol.toLowerCase(),
    ports: ports.toLowerCase() === 'all' ? '' : ports,
  };
}

export function parseRuleToProtocolRows(protocol: string, portRange: string): ProtocolRuleRow[] {
  const normalizedProto = (protocol || 'all').trim().toLowerCase();
  const normalizedPorts = (portRange || '').trim();

  if (normalizedProto === 'multi') {
    const parsed = normalizedPorts
      .split(';')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((segment) => {
        const colon = segment.indexOf(':');
        if (colon > 0) {
          return createProtocolRow(segment.slice(0, colon).trim(), segment.slice(colon + 1).trim());
        }
        return createProtocolRow(segment, '');
      });
    return parsed.length > 0 ? parsed : [createProtocolRow('all', '')];
  }

  return [createProtocolRow(normalizedProto, normalizedPorts)];
}

export function serializeProtocolRows(rows: ProtocolRuleRow[]): { protocol: string; portRange: string } {
  if (!rows || rows.length === 0) {
    return { protocol: 'all', portRange: 'all' };
  }
  if (rows.length === 1) {
    const proto = rows[0].protocol.trim().toLowerCase() || 'all';
    const supportsPorts = proto === 'tcp' || proto === 'udp';
    const ports = supportsPorts ? rows[0].ports.trim() || 'all' : 'all';
    return { protocol: proto, portRange: ports };
  }

  const segments = rows.map((row) => {
    const proto = row.protocol.trim().toLowerCase() || 'all';
    const supportsPorts = proto === 'tcp' || proto === 'udp';
    const ports = supportsPorts ? row.ports.trim() : '';
    return ports && ports.toLowerCase() !== 'all' ? `${proto}:${ports}` : proto;
  });

  return {
    protocol: 'multi',
    portRange: segments.join('; '),
  };
}

interface ProtocolRulesTableProps {
  value: ProtocolRuleRow[];
  onChange: (rows: ProtocolRuleRow[]) => void;
  allowMultiple?: boolean;
}

export const ProtocolRulesTable: React.FC<ProtocolRulesTableProps> = ({
  value,
  onChange,
  allowMultiple = false,
}) => {
  const rows = value.length > 0 ? value : [createProtocolRow('tcp', '')];
  const protocolOptions = allowMultiple
    ? [...BASE_PROTOCOL_OPTIONS, ...EXTENDED_NGFW_PROTOCOLS]
    : BASE_PROTOCOL_OPTIONS;

  const updateRow = (key: string, patch: Partial<ProtocolRuleRow>) => {
    onChange(
      rows.map((row) => {
        if (row.key !== key) return row;
        const nextProto = patch.protocol ?? row.protocol;
        const supportsPorts = nextProto === 'tcp' || nextProto === 'udp';
        return {
          ...row,
          ...patch,
          ports: supportsPorts ? (patch.ports ?? row.ports) : '',
        };
      }),
    );
  };

  const handleAddRow = () => {
    onChange([...rows, createProtocolRow('tcp', '')]);
  };

  const handleRemoveRow = (key: string) => {
    if (rows.length <= 1) return;
    onChange(rows.filter((r) => r.key !== key));
  };

  const columns: ColumnsType<ProtocolRuleRow> = [
    {
      title: '协议',
      dataIndex: 'protocol',
      width: 145,
      render: (proto: string, record) => (
        <Select
          size="small"
          style={{ width: '100%' }}
          value={proto}
          options={protocolOptions}
          onChange={(next) => updateRow(record.key, { protocol: next })}
        />
      ),
    },
    {
      title: '端口 / 范围',
      dataIndex: 'ports',
      render: (ports: string, record) => {
        const supportsPorts = record.protocol === 'tcp' || record.protocol === 'udp';
        if (!supportsPorts) {
          return <Input size="small" disabled value="全部 (ALL)" />;
        }
        return (
          <Input
            size="small"
            value={ports}
            placeholder="如 22、80,443 或 8000-8100（留空为全部）"
            onChange={(e) => updateRow(record.key, { ports: e.target.value })}
          />
        );
      },
    },
    ...(allowMultiple
      ? [
          {
            title: '操作',
            width: 60,
            align: 'center' as const,
            render: (_: unknown, record: ProtocolRuleRow) => (
              <Button
                type="text"
                danger
                size="small"
                icon={<DeleteOutlined />}
                disabled={rows.length <= 1}
                onClick={() => handleRemoveRow(record.key)}
              />
            ),
          },
        ]
      : []),
  ];

  return (
    <div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: 8,
        }}
      >
        <Typography.Text strong>协议与端口规则</Typography.Text>
        {allowMultiple && (
          <Button type="dashed" size="small" icon={<PlusOutlined />} onClick={handleAddRow}>
            添加协议
          </Button>
        )}
      </div>
      <Table<ProtocolRuleRow>
        rowKey="key"
        size="small"
        bordered
        pagination={false}
        columns={columns}
        dataSource={rows}
      />
    </div>
  );
};

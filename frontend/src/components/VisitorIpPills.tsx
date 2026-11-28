import React from 'react';
import { HomeOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { App as AntdApp, Button, Empty, Space, Spin, Tag, Tooltip } from 'antd';
import type { GeoIpInfo } from '../types/api';

interface VisitorIpPillsProps {
  ips: GeoIpInfo[];
  detecting: boolean;
  onRefresh: () => void;
  onSelectIp?: (cidr: string) => void;
  onSelectAll?: (cidrs: string[]) => void;
  cidrSuffix?: boolean;
}

export const VisitorIpPills: React.FC<VisitorIpPillsProps> = ({
  ips,
  detecting,
  onRefresh,
  onSelectIp,
  onSelectAll,
  cidrSuffix = true,
}) => {
  const { message } = AntdApp.useApp();

  const formatCidr = (ip: string) => {
    if (!cidrSuffix) return ip;
    return ip.includes(':') ? `${ip}/128` : `${ip}/32`;
  };

  const publicIps = ips.filter((item) => !item.isPrivate);
  const displayIps = publicIps.length > 0 ? publicIps : ips;

  const handlePillClick = async (item: GeoIpInfo) => {
    const cidr = formatCidr(item.ip);
    if (onSelectIp) {
      onSelectIp(cidr);
      return;
    }
    await navigator.clipboard.writeText(cidr);
    message.success(`已复制 ${cidr}`);
  };

  return (
    <Space orientation="vertical" size="small" style={{ width: '100%' }}>
      <Space wrap align="center">
        {detecting && displayIps.length === 0 ? (
          <Spin size="small" />
        ) : displayIps.length === 0 ? (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂未探测到公网 IP" style={{ marginBlock: 4 }} />
        ) : (
          displayIps.map((item) => {
            const cidr = formatCidr(item.ip);
            const code = item.countryCode?.toLowerCase();
            return (
              <Tooltip
                key={item.ip}
                title={
                  item.countryNameZh
                    ? `${item.countryNameZh} · 点击${onSelectIp ? '填入' : '复制'}`
                    : `点击${onSelectIp ? '填入' : '复制'}`
                }
              >
                <Tag
                  color={onSelectIp ? 'blue' : undefined}
                  variant="filled"
                  style={{ cursor: 'pointer', padding: '4px 10px', fontSize: 13 }}
                  onClick={() => void handlePillClick(item)}
                >
                  <Space size={6} align="center">
                    {code ? (
                      <span
                        className={`fi fi-${code}`}
                        style={{ borderRadius: 2, boxShadow: '0 0 0 1px rgba(128,128,128,0.2)' }}
                      />
                    ) : item.isPrivate ? (
                      <HomeOutlined />
                    ) : null}
                    <span style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>{cidr}</span>
                  </Space>
                </Tag>
              </Tooltip>
            );
          })
        )}

        <Button size="small" icon={<ReloadOutlined />} loading={detecting} onClick={onRefresh}>
          刷新探测
        </Button>

        {onSelectAll && displayIps.length > 1 && (
          <Button
            size="small"
            type="dashed"
            icon={<PlusOutlined />}
            onClick={() => onSelectAll(displayIps.map((i) => formatCidr(i.ip)))}
          >
            全部填入 ({displayIps.length})
          </Button>
        )}
      </Space>
    </Space>
  );
};

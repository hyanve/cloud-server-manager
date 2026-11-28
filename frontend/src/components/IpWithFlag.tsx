import React from 'react';
import { HomeOutlined } from '@ant-design/icons';
import { App as AntdApp, Space, Tag, Tooltip, Typography } from 'antd';

interface IpWithFlagProps {
  ip: string | null | undefined;
  countryCode?: string | null;
  countryName?: string | null;
  isPrivate?: boolean;
  cidrSuffix?: string;
  copyable?: boolean;
}

export const IpWithFlag: React.FC<IpWithFlagProps> = ({
  ip,
  countryCode,
  countryName,
  isPrivate,
  cidrSuffix,
  copyable = false,
}) => {
  const { message } = AntdApp.useApp();

  if (!ip) {
    return <span>-</span>;
  }

  const displayText = cidrSuffix && !ip.includes('/') ? `${ip}${cidrSuffix}` : ip;
  const code = countryCode?.trim().toLowerCase();

  const handleCopy = async () => {
    if (!copyable) return;
    await navigator.clipboard.writeText(displayText);
    message.success(`已复制 ${displayText}`);
  };

  const flagNode = code ? (
    <Tooltip title={countryName || code.toUpperCase()}>
      <span
        className={`fi fi-${code}`}
        style={{
          borderRadius: 2,
          boxShadow: '0 0 0 1px rgba(128,128,128,0.2)',
          flexShrink: 0,
        }}
      />
    </Tooltip>
  ) : isPrivate ? (
    <Tooltip title={countryName || '本地/内网地址'}>
      <Tag variant="filled" style={{ marginInlineEnd: 0, fontSize: 11, lineHeight: '16px', paddingInline: 4 }}>
        <HomeOutlined /> LOCAL
      </Tag>
    </Tooltip>
  ) : null;

  return (
    <Space size={6} align="center" style={{ whiteSpace: 'nowrap' }}>
      {flagNode}
      <Typography.Text
        code
        style={{
          margin: 0,
          cursor: copyable ? 'pointer' : undefined,
        }}
        onClick={copyable ? () => void handleCopy() : undefined}
      >
        {displayText}
      </Typography.Text>
    </Space>
  );
};

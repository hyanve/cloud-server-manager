import React from 'react';
import { Card, Result, Tag, Typography } from 'antd';
import { RocketOutlined } from '@ant-design/icons';

interface ComingSoonPageProps {
  title: string;
  phase: string;
  description: string;
}

export const ComingSoonPage: React.FC<ComingSoonPageProps> = ({ title, phase, description }) => {
  return (
    <Card>
      <Result
        icon={<RocketOutlined />}
        title={title}
        subTitle={
          <div>
            <Tag color="processing" style={{ marginBottom: 12 }}>
              {phase} 规划模块
            </Tag>
            <Typography.Paragraph type="secondary" style={{ maxWidth: 520, margin: '0 auto' }}>
              {description}
            </Typography.Paragraph>
          </div>
        }
      />
    </Card>
  );
};

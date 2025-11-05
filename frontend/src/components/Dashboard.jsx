import React from 'react';
import { Card, Row, Col, Statistic } from 'antd';
import { SecurityScanOutlined, WarningOutlined, BugOutlined } from '@ant-design/icons';

const Dashboard = () => {
  return (
    <div>
      <h1>Threat Intelligence Dashboard</h1>
      <Row gutter={16}>
        <Col span={8}>
          <Card>
            <Statistic
              title="Total Indicators"
              value={1234}
              prefix={<SecurityScanOutlined />}
            />
          </Card>
        </Col>
        <Col span={8}>
          <Card>
            <Statistic
              title="Active Threats"
              value={45}
              valueStyle={{ color: '#cf1322' }}
              prefix={<WarningOutlined />}
            />
          </Card>
        </Col>
        <Col span={8}>
          <Card>
            <Statistic
              title="Threat Actors"
              value={89}
              prefix={<BugOutlined />}
            />
          </Card>
        </Col>
      </Row>
    </div>
  );
};

export default Dashboard;

import React, { useState } from 'react';
import { useQuery, useLazyQuery } from '@apollo/client';
import {
  Card,
  Form,
  Input,
  Select,
  Button,
  Table,
  Tag,
  Space,
  Row,
  Col,
  Spin,
  message,
} from 'antd';
import { SearchOutlined, ReloadOutlined, ExportOutlined } from '@ant-design/icons';
import { SEARCH_INDICATORS } from '../api/queries';
import dayjs from 'dayjs';

const { Option } = Select;

const AdvancedSearch = () => {
  const [form] = Form.useForm();
  const [searchResults, setSearchResults] = useState([]);
  
  const [executeSearch, { loading, data, error }] = useLazyQuery(SEARCH_INDICATORS, {
    onCompleted: (data) => {
      setSearchResults(data.searchIndicators || []);
      message.success(`Found ${data.searchIndicators?.length || 0} indicators`);
    },
    onError: (error) => {
      message.error(`Search failed: ${error.message}`);
    },
  });

  const handleSearch = (values) => {
    const { query, type, threatLevel, tags } = values;
    
    executeSearch({
      variables: {
        query: query || undefined,
        type: type || undefined,
        threatLevel: threatLevel || undefined,
        tags: tags || undefined,
        limit: 100,
      },
    });
  };

  const handleReset = () => {
    form.resetFields();
    setSearchResults([]);
  };

  const handleExport = () => {
    const json = JSON.stringify(searchResults, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `indicators_${dayjs().format('YYYYMMDD_HHmmss')}.json`;
    link.click();
    URL.revokeObjectURL(url);
    message.success('Indicators exported successfully');
  };

  const getThreatLevelColor = (level) => {
    const colors = {
      critical: 'red',
      high: 'orange',
      medium: 'gold',
      low: 'blue',
      info: 'default',
    };
    return colors[level?.toLowerCase()] || 'default';
  };

  const getIndicatorTypeColor = (type) => {
    const colors = {
      'ipv4-addr': 'blue',
      'ipv6-addr': 'cyan',
      'domain-name': 'green',
      'url': 'geekblue',
      'email-addr': 'purple',
      'file:hashes.MD5': 'magenta',
      'file:hashes.SHA-1': 'red',
      'file:hashes.SHA-256': 'volcano',
    };
    return colors[type] || 'default';
  };

  const columns = [
    {
      title: 'Type',
      dataIndex: 'type',
      key: 'type',
      width: 150,
      render: (type) => (
        <Tag color={getIndicatorTypeColor(type)}>
          {type?.replace('file:hashes.', '').replace(/['"]/g, '')}
        </Tag>
      ),
    },
    {
      title: 'Value',
      dataIndex: 'value',
      key: 'value',
      ellipsis: true,
      render: (value) => <code style={{ fontSize: '12px' }}>{value}</code>,
    },
    {
      title: 'Threat Level',
      dataIndex: 'threatLevel',
      key: 'threatLevel',
      width: 120,
      render: (level) => (
        <Tag color={getThreatLevelColor(level)}>{level?.toUpperCase()}</Tag>
      ),
    },
    {
      title: 'Confidence',
      dataIndex: 'confidence',
      key: 'confidence',
      width: 100,
      render: (confidence) => `${confidence}%`,
    },
    {
      title: 'Source',
      dataIndex: 'source',
      key: 'source',
      width: 120,
    },
    {
      title: 'First Seen',
      dataIndex: 'firstSeen',
      key: 'firstSeen',
      width: 180,
      render: (date) => dayjs(date).format('YYYY-MM-DD HH:mm'),
    },
    {
      title: 'Last Seen',
      dataIndex: 'lastSeen',
      key: 'lastSeen',
      width: 180,
      render: (date) => dayjs(date).format('YYYY-MM-DD HH:mm'),
    },
    {
      title: 'Tags',
      dataIndex: 'tags',
      key: 'tags',
      render: (tags) => (
        <Space size={[0, 4]} wrap>
          {tags?.slice(0, 3).map((tag) => (
            <Tag key={tag} style={{ fontSize: '11px' }}>
              {tag}
            </Tag>
          ))}
          {tags?.length > 3 && <Tag>+{tags.length - 3}</Tag>}
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px' }}>
      <Card
        title="Advanced Indicator Search"
        extra={
          <Space>
            <Button
              icon={<ExportOutlined />}
              onClick={handleExport}
              disabled={searchResults.length === 0}
            >
              Export Results
            </Button>
          </Space>
        }
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSearch}
          initialValues={{
            query: '',
            type: undefined,
            threatLevel: undefined,
            tags: undefined,
          }}
        >
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                name="query"
                label="Search Query"
                tooltip="Search in indicator values, descriptions, and tags"
              >
                <Input
                  placeholder="Enter IP, domain, hash, or keyword"
                  prefix={<SearchOutlined />}
                  size="large"
                />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="type" label="Indicator Type">
                <Select placeholder="Select type" allowClear size="large">
                  <Option value="ipv4-addr">IPv4</Option>
                  <Option value="ipv6-addr">IPv6</Option>
                  <Option value="domain-name">Domain</Option>
                  <Option value="url">URL</Option>
                  <Option value="email-addr">Email</Option>
                  <Option value="file:hashes.MD5">MD5</Option>
                  <Option value="file:hashes.'SHA-1'">SHA-1</Option>
                  <Option value="file:hashes.'SHA-256'">SHA-256</Option>
                </Select>
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="threatLevel" label="Threat Level">
                <Select placeholder="Select level" allowClear size="large">
                  <Option value="critical">Critical</Option>
                  <Option value="high">High</Option>
                  <Option value="medium">Medium</Option>
                  <Option value="low">Low</Option>
                  <Option value="info">Info</Option>
                </Select>
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={16}>
            <Col span={16}>
              <Form.Item name="tags" label="Tags">
                <Select
                  mode="tags"
                  placeholder="Enter tags"
                  size="large"
                  style={{ width: '100%' }}
                />
              </Form.Item>
            </Col>
            <Col span={8} style={{ display: 'flex', alignItems: 'flex-end' }}>
              <Form.Item style={{ width: '100%', marginBottom: 0 }}>
                <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
                  <Button onClick={handleReset} icon={<ReloadOutlined />}>
                    Reset
                  </Button>
                  <Button
                    type="primary"
                    htmlType="submit"
                    icon={<SearchOutlined />}
                    loading={loading}
                    size="large"
                  >
                    Search
                  </Button>
                </Space>
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Card>

      <Card
        style={{ marginTop: '24px' }}
        title={`Search Results (${searchResults.length})`}
      >
        {loading ? (
          <div style={{ textAlign: 'center', padding: '50px' }}>
            <Spin size="large" />
          </div>
        ) : (
          <Table
            columns={columns}
            dataSource={searchResults}
            rowKey="id"
            pagination={{
              pageSize: 20,
              showSizeChanger: true,
              showTotal: (total) => `Total ${total} indicators`,
            }}
            scroll={{ x: 1200 }}
            size="small"
          />
        )}
      </Card>
    </div>
  );
};

export default AdvancedSearch;

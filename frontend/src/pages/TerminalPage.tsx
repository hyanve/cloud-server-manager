import React, { useCallback, useEffect, useRef, useState } from 'react';
import { PlusOutlined, SettingOutlined } from '@ant-design/icons';
import { Button, Empty, Select, Space, Tabs, theme } from 'antd';
import { useSearchParams } from 'react-router-dom';
import { api } from '../api/endpoints';
import { ServerSshConfigModal } from '../components/ServerSshConfigModal';
import { WebTerminalInstance } from '../components/WebTerminalInstance';
import type { ServerInstance } from '../types/api';

interface TerminalTab {
  key: string;
  label: string;
  server: ServerInstance;
}

export const TerminalPage: React.FC = () => {
  const { token } = theme.useToken();
  const [searchParams, setSearchParams] = useSearchParams();
  const [servers, setServers] = useState<ServerInstance[]>([]);
  const [selectedServerId, setSelectedServerId] = useState<string | undefined>();
  const [tabs, setTabs] = useState<TerminalTab[]>([]);
  const [activeKey, setActiveKey] = useState<string | undefined>();

  const [configServer, setConfigServer] = useState<ServerInstance | null>(null);
  const [connectAfterConfig, setConnectAfterConfig] = useState(false);

  const tabSeqRef = useRef(1);
  const handledQueryRef = useRef<string | null>(null);

  const openServerTab = useCallback((server: ServerInstance) => {
    const seq = tabSeqRef.current++;
    const key = `${server.id}-${seq}`;
    const label = `${server.name} #${seq}`;
    setTabs((prev) => [...prev, { key, label, server }]);
    setActiveKey(key);
  }, []);

  const handleOpenRequest = useCallback(
    (server: ServerInstance) => {
      if (!server.sshConfigured) {
        setConfigServer(server);
        setConnectAfterConfig(true);
        return;
      }
      openServerTab(server);
    },
    [openServerTab],
  );

  const loadServers = useCallback(async () => {
    const list = await api.servers.list();
    setServers(list);
    return list;
  }, []);

  useEffect(() => {
    void loadServers().then((list) => {
      const targetId = searchParams.get('serverId');
      if (targetId && handledQueryRef.current !== targetId) {
        handledQueryRef.current = targetId;
        const found = list.find((s) => s.id === targetId);
        if (found) {
          setSelectedServerId(found.id);
          handleOpenRequest(found);
          setSearchParams({}, { replace: true });
        }
      } else if (!selectedServerId && list.length > 0) {
        setSelectedServerId(list[0].id);
      }
    });
  }, [loadServers, searchParams, setSearchParams, handleOpenRequest, selectedServerId]);

  const handleCloseTab = (targetKey: string) => {
    setTabs((prev) => {
      const next = prev.filter((t) => t.key !== targetKey);
      if (activeKey === targetKey) {
        setActiveKey(next.length > 0 ? next[next.length - 1].key : undefined);
      }
      return next;
    });
  };

  const handleSavedServer = (updated: ServerInstance) => {
    setServers((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
    setTabs((prev) => prev.map((t) => (t.server.id === updated.id ? { ...t, server: updated } : t)));
  };

  const selectedServer = servers.find((s) => s.id === selectedServerId) ?? null;

  const selectorControls = (
    <Space size="small" style={{ paddingRight: 8 }}>
      <Select
        showSearch
        size="small"
        optionFilterProp="label"
        style={{ width: 250 }}
        placeholder="选择服务器"
        value={selectedServerId}
        onChange={setSelectedServerId}
        options={servers.map((s) => ({
          label: `${s.name} (${s.ipv4Public || s.ipv6Public || s.sshHostOverride || s.remoteId})`,
          value: s.id,
        }))}
      />
      {selectedServer && (
        <Button
          size="small"
          icon={<SettingOutlined />}
          title="SSH 连接配置"
          onClick={() => {
            setConfigServer(selectedServer);
            setConnectAfterConfig(false);
          }}
        />
      )}
      <Button
        size="small"
        type="primary"
        icon={<PlusOutlined />}
        disabled={!selectedServer}
        onClick={() => selectedServer && handleOpenRequest(selectedServer)}
      >
        新建终端
      </Button>
    </Space>
  );

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        flex: 1,
        height: '100%',
        minHeight: 0,
        background: token.colorBgContainer,
      }}
    >
      {tabs.length === 0 ? (
        <>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'flex-end',
              padding: '8px 12px',
              borderBottom: `1px solid ${token.colorBorderSecondary}`,
            }}
          >
            {selectorControls}
          </div>
          <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="选择服务器并新建终端" />
          </div>
        </>
      ) : (
        <>
          <Tabs
            hideAdd
            size="small"
            type="editable-card"
            activeKey={activeKey}
            onChange={setActiveKey}
            onEdit={(key, action) => {
              if (action === 'remove' && typeof key === 'string') {
                handleCloseTab(key);
              }
            }}
            tabBarExtraContent={{ right: selectorControls }}
            tabBarStyle={{
              margin: 0,
              padding: '6px 8px 0 8px',
              borderBottom: `1px solid ${token.colorBorderSecondary}`,
            }}
            items={tabs.map((tab) => ({
              key: tab.key,
              label: tab.label,
            }))}
          />

          <div style={{ flex: 1, minHeight: 0, position: 'relative' }}>
            {tabs.map((tab) => (
              <div
                key={tab.key}
                style={{
                  display: activeKey === tab.key ? 'flex' : 'none',
                  height: '100%',
                  width: '100%',
                }}
              >
                <WebTerminalInstance
                  server={tab.server}
                  active={activeKey === tab.key}
                  onOpenConfig={(srv) => {
                    setConfigServer(srv);
                    setConnectAfterConfig(false);
                  }}
                />
              </div>
            ))}
          </div>
        </>
      )}

      <ServerSshConfigModal
        open={Boolean(configServer)}
        server={configServer}
        onClose={() => {
          setConfigServer(null);
          setConnectAfterConfig(false);
        }}
        onSaved={handleSavedServer}
        onSaveAndConnect={
          connectAfterConfig
            ? (updated) => {
                handleSavedServer(updated);
                setConfigServer(null);
                setConnectAfterConfig(false);
                openServerTab(updated);
              }
            : undefined
        }
      />
    </div>
  );
};

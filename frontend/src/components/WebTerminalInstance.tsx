import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ClearOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  GlobalOutlined,
  ReloadOutlined,
  SettingOutlined,
  ZoomInOutlined,
  ZoomOutOutlined,
} from '@ant-design/icons';
import { App as AntdApp, Button, Space, Tag, Tooltip } from 'antd';
import { FitAddon } from '@xterm/addon-fit';
import { WebLinksAddon } from '@xterm/addon-web-links';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { api } from '../api/endpoints';
import { ApiError } from '../api/http';
import type { ServerInstance } from '../types/api';

type TerminalConnectionState = 'idle' | 'connecting' | 'connected' | 'closed' | 'error';

interface WebTerminalInstanceProps {
  server: ServerInstance;
  active: boolean;
  onOpenConfig: (server: ServerInstance) => void;
}

interface WsIncomingMessage {
  type: 'output' | 'status' | 'pong';
  data?: string;
  state?: 'connecting' | 'connected' | 'closed' | 'error';
  message?: string;
  proxyUsed?: string;
}

export const WebTerminalInstance: React.FC<WebTerminalInstanceProps> = ({ server, active, onOpenConfig }) => {
  const { message } = AntdApp.useApp();
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const hostRef = useRef<HTMLDivElement | null>(null);
  const terminalRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const heartbeatRef = useRef<number | null>(null);

  const [state, setState] = useState<TerminalConnectionState>('idle');
  const [errorDetail, setErrorDetail] = useState<string | null>(null);
  const [proxyUsed, setProxyUsed] = useState<string | null>(server.sshProxyName ?? null);
  const [fontSize, setFontSize] = useState(14);
  const [fullscreen, setFullscreen] = useState(false);

  const sendResize = useCallback((cols: number, rows: number) => {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'resize', cols, rows }));
    }
  }, []);

  const fitAndNotify = useCallback(() => {
    const fit = fitAddonRef.current;
    const term = terminalRef.current;
    if (!fit || !term) return;
    try {
      fit.fit();
      sendResize(term.cols, term.rows);
    } catch {
      // Ignore while hidden
    }
  }, [sendResize]);

  const cleanupSocket = useCallback(() => {
    if (heartbeatRef.current !== null) {
      window.clearInterval(heartbeatRef.current);
      heartbeatRef.current = null;
    }
    if (wsRef.current) {
      try {
        wsRef.current.close();
      } catch {
        // Ignore
      }
      wsRef.current = null;
    }
  }, []);

  const connect = useCallback(async () => {
    cleanupSocket();
    const term = terminalRef.current;
    if (!term) return;

    setState('connecting');
    setErrorDetail(null);

    try {
      const ticket = await api.ssh.createTicket({
        serverId: server.id,
        cols: term.cols || 120,
        rows: term.rows || 32,
      });

      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${wsProto}//${window.location.host}${ticket.wsPath}?ticket=${encodeURIComponent(ticket.ticket)}`;
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        fitAndNotify();
        heartbeatRef.current = window.setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 25000);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data as string) as WsIncomingMessage;
          if (msg.type === 'output' && msg.data) {
            term.write(msg.data);
          } else if (msg.type === 'status') {
            if (msg.proxyUsed) {
              setProxyUsed(msg.proxyUsed);
            }
            if (msg.state === 'connected') {
              setState('connected');
              setErrorDetail(null);
              term.focus();
              fitAndNotify();
            } else if (msg.state === 'error') {
              setState('error');
              setErrorDetail(msg.message ?? '连接失败');
              term.writeln(`\r\n\x1b[31m[Error] ${msg.message ?? 'SSH connection error'}\x1b[0m`);
            } else if (msg.state === 'closed') {
              setState('closed');
              term.writeln(`\r\n\x1b[33m[Closed] ${msg.message ?? 'Session closed'}\x1b[0m`);
            } else if (msg.state === 'connecting') {
              setState('connecting');
            }
          }
        } catch {
          // Ignore malformed control packet
        }
      };

      ws.onclose = () => {
        if (heartbeatRef.current !== null) {
          window.clearInterval(heartbeatRef.current);
          heartbeatRef.current = null;
        }
        setState((prev) => (prev === 'error' ? 'error' : 'closed'));
      };

      ws.onerror = () => {
        setState('error');
        setErrorDetail('WebSocket 传输异常');
      };
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : '无法建立 SSH 连接';
      setState('error');
      setErrorDetail(msg);
      term.writeln(`\r\n\x1b[31m[Failed] ${msg}\x1b[0m`);
    }
  }, [cleanupSocket, fitAndNotify, server]);

  useEffect(() => {
    const container = hostRef.current;
    if (!container) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize,
      fontFamily: '"JetBrains Mono", Menlo, Monaco, Consolas, "Courier New", monospace',
      theme: {
        background: '#11161d',
        foreground: '#e6edf3',
        cursor: '#58a6ff',
      },
      scrollback: 5000,
    });
    const fitAddon = new FitAddon();
    const webLinksAddon = new WebLinksAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(webLinksAddon);
    term.open(container);
    fitAddon.fit();

    terminalRef.current = term;
    fitAddonRef.current = fitAddon;

    const dataSub = term.onData((data) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'input', data }));
      }
    });

    const resizeObserver = new ResizeObserver(() => {
      fitAndNotify();
    });
    resizeObserver.observe(container);

    void connect();

    return () => {
      resizeObserver.disconnect();
      dataSub.dispose();
      cleanupSocket();
      term.dispose();
      terminalRef.current = null;
      fitAddonRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [server.id]);

  useEffect(() => {
    if (terminalRef.current) {
      terminalRef.current.options.fontSize = fontSize;
      fitAndNotify();
    }
  }, [fontSize, fitAndNotify]);

  useEffect(() => {
    if (active) {
      window.setTimeout(() => {
        fitAndNotify();
        terminalRef.current?.focus();
      }, 40);
    }
  }, [active, fitAndNotify]);

  const toggleFullscreen = async () => {
    const el = wrapperRef.current;
    if (!el) return;
    if (!document.fullscreenElement) {
      await el.requestFullscreen();
      setFullscreen(true);
    } else {
      await document.exitFullscreen();
      setFullscreen(false);
    }
  };

  useEffect(() => {
    const onFsChange = () => {
      setFullscreen(Boolean(document.fullscreenElement));
      fitAndNotify();
    };
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, [fitAndNotify]);

  const displayIp = server.sshHostOverride || server.ipv4Public || server.ipv6Public;
  const countryCode = server.countryCode?.trim().toLowerCase();
  const stateColor =
    state === 'connected' ? 'success' : state === 'connecting' ? 'processing' : state === 'error' ? 'error' : 'default';
  const stateLabel =
    state === 'connected' ? '已连接' : state === 'connecting' ? '连接中' : state === 'error' ? '连接异常' : '已断开';

  const handleCopyEndpoint = async () => {
    if (!displayIp) return;
    await navigator.clipboard.writeText(displayIp);
    message.success(`已复制 ${displayIp}`);
  };

  return (
    <div
      ref={wrapperRef}
      style={{
        display: 'flex',
        flexDirection: 'column',
        height: '100%',
        width: '100%',
        flex: 1,
        minHeight: 0,
        background: '#11161d',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '6px 12px',
          background: '#161b22',
          borderBottom: '1px solid #2b323b',
          flexWrap: 'wrap',
          gap: 8,
        }}
      >
        <Space wrap size="small" align="center">
          <Tag color={stateColor} style={{ marginInlineEnd: 0 }}>
            {stateLabel}
          </Tag>
          {countryCode && (
            <span
              className={`fi fi-${countryCode}`}
              style={{ borderRadius: 2, boxShadow: '0 0 0 1px rgba(255,255,255,0.2)' }}
            />
          )}
          <Tooltip title={displayIp ? '点击复制 IP' : undefined}>
            <span
              onClick={() => void handleCopyEndpoint()}
              style={{
                color: '#e6edf3',
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                fontSize: 12,
                cursor: displayIp ? 'pointer' : 'default',
              }}
            >
              {server.sshUsername}@{displayIp ?? server.name}:{server.sshPort}
            </span>
          </Tooltip>
          {proxyUsed && proxyUsed !== '直连' && (
            <Tag icon={<GlobalOutlined />} color="purple" style={{ marginInlineEnd: 0 }}>
              {proxyUsed}
            </Tag>
          )}
          {state === 'error' && errorDetail && (
            <span style={{ color: '#ff7b72', fontSize: 12 }}>{errorDetail}</span>
          )}
        </Space>

        <Space size={2} align="center">
          <Tooltip title="缩小字体">
            <Button
              size="small"
              type="text"
              style={{ color: '#c9d1d9' }}
              icon={<ZoomOutOutlined />}
              onClick={() => setFontSize((s) => Math.max(11, s - 1))}
            />
          </Tooltip>
          <Tooltip title="放大字体">
            <Button
              size="small"
              type="text"
              style={{ color: '#c9d1d9' }}
              icon={<ZoomInOutlined />}
              onClick={() => setFontSize((s) => Math.min(24, s + 1))}
            />
          </Tooltip>
          <Tooltip title="清屏">
            <Button
              size="small"
              type="text"
              style={{ color: '#c9d1d9' }}
              icon={<ClearOutlined />}
              onClick={() => terminalRef.current?.clear()}
            />
          </Tooltip>
          <Button
            size="small"
            type="text"
            style={{ color: '#c9d1d9' }}
            icon={<SettingOutlined />}
            onClick={() => onOpenConfig(server)}
          >
            SSH 配置
          </Button>
          <Button
            size="small"
            type="text"
            style={{ color: '#58a6ff' }}
            icon={<ReloadOutlined />}
            onClick={() => void connect()}
          >
            重连
          </Button>
          <Tooltip title={fullscreen ? '退出全屏' : '全屏'}>
            <Button
              size="small"
              type="text"
              style={{ color: '#c9d1d9' }}
              icon={fullscreen ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
              onClick={() => void toggleFullscreen()}
            />
          </Tooltip>
        </Space>
      </div>

      <div
        ref={hostRef}
        style={{
          flex: 1,
          minHeight: 0,
          padding: 8,
          background: '#11161d',
        }}
      />
    </div>
  );
};

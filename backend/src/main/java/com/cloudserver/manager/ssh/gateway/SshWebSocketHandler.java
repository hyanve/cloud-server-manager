package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.compute.CloudSyncService;
import com.cloudserver.manager.config.CsmProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import org.apache.sshd.client.channel.ChannelShell;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.handler.ConcurrentWebSocketSessionDecorator;
import org.springframework.web.socket.handler.TextWebSocketHandler;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CoderResult;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class SshWebSocketHandler extends TextWebSocketHandler {

    private static final String ATTR_BRIDGE = "sshBridge";

    private final SshClientManager sshClientManager;
    private final CloudSyncService syncService;
    private final SshSessionRegistry sessionRegistry;
    private final AuditService auditService;
    private final CsmProperties properties;
    private final ObjectMapper objectMapper;
    private final AtomicInteger workerSeq = new AtomicInteger(1);
    private final ExecutorService ioExecutor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "csm-ssh-io-" + workerSeq.getAndIncrement());
        t.setDaemon(true);
        return t;
    });

    public SshWebSocketHandler(
            SshClientManager sshClientManager,
            CloudSyncService syncService,
            SshSessionRegistry sessionRegistry,
            AuditService auditService,
            CsmProperties properties,
            ObjectMapper objectMapper
    ) {
        this.sshClientManager = sshClientManager;
        this.syncService = syncService;
        this.sessionRegistry = sessionRegistry;
        this.auditService = auditService;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @PreDestroy
    public void shutdown() {
        sessionRegistry.closeAll("Server shutting down");
        ioExecutor.shutdownNow();
    }

    @Override
    public void afterConnectionEstablished(WebSocketSession rawSession) throws Exception {
        SshWsTicketStore.WsTicketPayload ticket =
                (SshWsTicketStore.WsTicketPayload) rawSession.getAttributes().get(SshHandshakeInterceptor.ATTR_TICKET_PAYLOAD);
        if (ticket == null) {
            rawSession.close(CloseStatus.POLICY_VIOLATION);
            return;
        }

        WebSocketSession safeSession = new ConcurrentWebSocketSessionDecorator(rawSession, 10_000, 512 * 1024);
        TerminalBridge bridge = new TerminalBridge(safeSession, ticket);
        if (!sessionRegistry.tryRegister(rawSession.getId(), bridge)) {
            sendJson(safeSession, Map.of(
                    "type", "status",
                    "state", "error",
                    "message", "并发 Web SSH 会话已达上限"
            ));
            safeSession.close(new CloseStatus(1013, "Too many concurrent SSH sessions"));
            return;
        }

        rawSession.getAttributes().put(ATTR_BRIDGE, bridge);
        sendJson(safeSession, Map.of(
                "type", "status",
                "state", "connecting",
                "message", "正在建立 SSH 连接..."
        ));
        ioExecutor.submit(bridge::run);
    }

    @Override
    protected void handleTextMessage(WebSocketSession session, TextMessage message) {
        TerminalBridge bridge = (TerminalBridge) session.getAttributes().get(ATTR_BRIDGE);
        if (bridge == null) {
            return;
        }
        try {
            JsonNode root = objectMapper.readTree(message.getPayload());
            String type = root.path("type").asText("");
            switch (type) {
                case "input" -> {
                    String data = root.path("data").asText(null);
                    if (data != null && !data.isEmpty()) {
                        bridge.writeInput(data);
                    }
                }
                case "resize" -> {
                    int cols = clamp(root.path("cols").asInt(120), 20, 500);
                    int rows = clamp(root.path("rows").asInt(32), 5, 200);
                    bridge.resize(cols, rows);
                }
                case "ping" -> bridge.sendPong();
                default -> {
                }
            }
        } catch (Exception ignored) {
        }
    }

    @Override
    public void afterConnectionClosed(WebSocketSession session, CloseStatus status) {
        TerminalBridge bridge = (TerminalBridge) session.getAttributes().get(ATTR_BRIDGE);
        if (bridge != null) {
            bridge.close("WebSocket closed");
        }
    }

    @Override
    public void handleTransportError(WebSocketSession session, Throwable exception) {
        TerminalBridge bridge = (TerminalBridge) session.getAttributes().get(ATTR_BRIDGE);
        if (bridge != null) {
            bridge.close("Transport error");
        }
    }

    private void sendJson(WebSocketSession session, Map<String, Object> payload) {
        if (!session.isOpen()) {
            return;
        }
        try {
            session.sendMessage(new TextMessage(objectMapper.writeValueAsString(payload)));
        } catch (Exception ignored) {
        }
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private final class TerminalBridge implements SshSessionRegistry.ActiveSessionHandle {

        private final WebSocketSession wsSession;
        private final SshWsTicketStore.WsTicketPayload ticket;
        private final AtomicBoolean closed = new AtomicBoolean(false);
        private final Object writeLock = new Object();

        private volatile SshClientManager.OpenedSshSession openedSession;
        private volatile ChannelShell shell;
        private volatile OutputStream sshIn;
        private long startedAt = System.currentTimeMillis();

        TerminalBridge(WebSocketSession wsSession, SshWsTicketStore.WsTicketPayload ticket) {
            this.wsSession = wsSession;
            this.ticket = ticket;
        }

        void run() {
            boolean connectedAuditRecorded = false;
            try {
                SshClientManager.SshConnectSpec spec = sshClientManager.resolveConnectSpecForTicket(ticket);
                SshClientManager.OpenedSshSession opened = sshClientManager.openSession(
                        spec,
                        fp -> syncService.updateHostKeyFingerprint(spec.serverId(), fp)
                );
                this.openedSession = opened;

                if (closed.get()) {
                    opened.close();
                    return;
                }

                long connectTimeoutMs = Math.max(1000L, properties.getSsh().getConnectTimeoutMs());
                ChannelShell channel = opened.session().createShellChannel();
                channel.setUsePty(true);
                channel.setPtyType("xterm-256color");
                channel.setPtyColumns(ticket.cols());
                channel.setPtyLines(ticket.rows());
                channel.setPtyWidth(ticket.cols() * 8);
                channel.setPtyHeight(ticket.rows() * 16);
                channel.setRedirectErrorStream(true);
                channel.open().verify(connectTimeoutMs);

                this.shell = channel;
                this.sshIn = channel.getInvertedIn();
                this.startedAt = System.currentTimeMillis();

                auditService.record(
                        ticket.userId(),
                        "ssh.session_started",
                        "server",
                        ticket.serverId(),
                        ticket.clientIp(),
                        Map.of(
                                "host", ticket.host(),
                                "port", ticket.port(),
                                "username", ticket.username(),
                                "proxyUsed", opened.proxyUsed(),
                                "hostFingerprint", opened.hostFingerprint() != null ? opened.hostFingerprint() : ""
                        )
                );
                connectedAuditRecorded = true;

                Map<String, Object> connectedMsg = new LinkedHashMap<>();
                connectedMsg.put("type", "status");
                connectedMsg.put("state", "connected");
                connectedMsg.put("hostFingerprint", opened.hostFingerprint());
                connectedMsg.put("proxyUsed", opened.proxyUsed());
                connectedMsg.put("serverBanner", opened.serverBanner());
                connectedMsg.put("message", "SSH 连接已建立");
                sendJson(wsSession, connectedMsg);

                streamShellOutput(channel.getInvertedOut());

                if (!closed.get()) {
                    sendJson(wsSession, Map.of(
                            "type", "status",
                            "state", "closed",
                            "message", "远端终端会话已结束"
                    ));
                }
            } catch (Exception ex) {
                if (!closed.get()) {
                    String err = ex.getMessage() != null && !ex.getMessage().isBlank()
                            ? ex.getMessage()
                            : ex.getClass().getSimpleName();
                    sendJson(wsSession, Map.of(
                            "type", "status",
                            "state", "error",
                            "message", err
                    ));
                }
            } finally {
                if (connectedAuditRecorded) {
                    long durationMs = Math.max(0L, System.currentTimeMillis() - startedAt);
                    auditService.record(
                            ticket.userId(),
                            "ssh.session_closed",
                            "server",
                            ticket.serverId(),
                            ticket.clientIp(),
                            Map.of(
                                    "host", ticket.host(),
                                    "port", ticket.port(),
                                    "durationMs", durationMs
                            )
                    );
                }
                close("Session finished");
            }
        }

        private void streamShellOutput(InputStream in) throws IOException {
            byte[] rawBuf = new byte[8192];
            ByteBuffer inBuf = ByteBuffer.allocate(8192 + 16);
            CharBuffer charBuf = CharBuffer.allocate(8192 + 16);
            CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPLACE)
                    .onUnmappableCharacter(CodingErrorAction.REPLACE);

            int read;
            while (!closed.get() && (read = in.read(rawBuf)) != -1) {
                if (read == 0) {
                    continue;
                }
                inBuf.put(rawBuf, 0, read);
                inBuf.flip();
                charBuf.clear();
                CoderResult result = decoder.decode(inBuf, charBuf, false);
                charBuf.flip();
                if (charBuf.hasRemaining()) {
                    sendJson(wsSession, Map.of("type", "output", "data", charBuf.toString()));
                }
                inBuf.compact();
                if (result.isOverflow()) {
                    charBuf.clear();
                }
            }

            inBuf.flip();
            charBuf.clear();
            decoder.decode(inBuf, charBuf, true);
            decoder.flush(charBuf);
            charBuf.flip();
            if (charBuf.hasRemaining()) {
                sendJson(wsSession, Map.of("type", "output", "data", charBuf.toString()));
            }
        }

        void writeInput(String data) {
            OutputStream out = this.sshIn;
            if (out == null || closed.get()) {
                return;
            }
            synchronized (writeLock) {
                try {
                    out.write(data.getBytes(StandardCharsets.UTF_8));
                    out.flush();
                } catch (IOException e) {
                    close("SSH stdin closed");
                }
            }
        }

        void resize(int cols, int rows) {
            ChannelShell sh = this.shell;
            if (sh == null || closed.get() || !sh.isOpen()) {
                return;
            }
            try {
                sh.sendWindowChange(cols, rows);
            } catch (IOException ignored) {
            }
        }

        void sendPong() {
            sendJson(wsSession, Map.of("type", "pong"));
        }

        @Override
        public void close(String reason) {
            if (!closed.compareAndSet(false, true)) {
                return;
            }
            sessionRegistry.unregister(wsSession.getId());

            if (wsSession.isOpen() && reason != null && reason.contains("Vault")) {
                sendJson(wsSession, Map.of(
                        "type", "status",
                        "state", "closed",
                        "message", "保险库已锁定，SSH 会话已安全断开"
                ));
            }
            if (shell != null) {
                try {
                    shell.close(true);
                } catch (Exception ignored) {
                }
            }
            if (openedSession != null) {
                openedSession.close();
            }
            if (wsSession.isOpen()) {
                try {
                    wsSession.close(CloseStatus.NORMAL);
                } catch (Exception ignored) {
                }
            }
        }
    }
}

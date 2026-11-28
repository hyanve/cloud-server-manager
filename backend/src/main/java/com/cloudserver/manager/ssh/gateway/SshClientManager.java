package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.audit.AuditService;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.compute.CloudSyncService;
import com.cloudserver.manager.compute.entity.ServerInstanceEntity;
import com.cloudserver.manager.config.CsmProperties;
import com.cloudserver.manager.proxy.DecryptedProxySpec;
import com.cloudserver.manager.proxy.ProxyService;
import com.cloudserver.manager.ssh.SshCredentialService;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.nio.NioEventLoopGroup;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.keyverifier.ServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.digest.BuiltinDigests;
import org.apache.sshd.core.CoreModuleProperties;
import org.springframework.stereotype.Component;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

@Component
public class SshClientManager {

    private final CsmProperties properties;
    private final CloudSyncService syncService;
    private final SshCredentialService credentialService;
    private final ProxyService proxyService;
    private final AuditService auditService;

    private EventLoopGroup ioEventLoopGroup;
    private SshClient sshClient;

    public SshClientManager(
            CsmProperties properties,
            CloudSyncService syncService,
            SshCredentialService credentialService,
            ProxyService proxyService,
            AuditService auditService
    ) {
        this.properties = properties;
        this.syncService = syncService;
        this.credentialService = credentialService;
        this.proxyService = proxyService;
        this.auditService = auditService;
    }

    @PostConstruct
    public void start() {
        long connectTimeoutMs = Math.max(1000L, properties.getSsh().getConnectTimeoutMs());
        int heartbeatSeconds = Math.max(5, properties.getSsh().getHeartbeatIntervalSeconds());

        this.ioEventLoopGroup = new NioEventLoopGroup(2);
        this.sshClient = SshClient.setUpDefaultClient();
        this.sshClient.setIoServiceFactoryFactory(
                new ProxyAwareNettyIoServiceFactoryFactory(ioEventLoopGroup, connectTimeoutMs)
        );
        CoreModuleProperties.IO_CONNECT_TIMEOUT.set(sshClient, Duration.ofMillis(connectTimeoutMs));
        CoreModuleProperties.HEARTBEAT_INTERVAL.set(sshClient, Duration.ofSeconds(heartbeatSeconds));
        this.sshClient.start();
    }

    @PreDestroy
    public void stop() {
        if (sshClient != null) {
            try {
                sshClient.stop();
            } catch (Exception ignored) {
            }
        }
        if (ioEventLoopGroup != null) {
            ioEventLoopGroup.shutdownGracefully(0, 2, TimeUnit.SECONDS);
        }
    }

    public SshConnectSpec resolveConnectSpec(
            String serverId,
            String hostOverride,
            Integer portOverride,
            String usernameOverride,
            String credentialIdOverride,
            String proxyIdOverride,
            boolean resetHostKeyFingerprint
    ) {
        ServerInstanceEntity server = syncService.requireServer(serverId);

        String host = trimToNull(hostOverride);
        if (host == null) {
            host = trimToNull(server.getSshHostOverride());
        }
        if (host == null) {
            host = trimToNull(server.getIpv4Public());
        }
        if (host == null) {
            host = trimToNull(server.getIpv6Public());
        }
        if (host == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Server has no reachable IP or SSH host override");
        }

        int port = portOverride != null
                ? portOverride
                : (server.getSshPort() != null && server.getSshPort() > 0 ? server.getSshPort() : 22);
        if (port < 1 || port > 65535) {
            throw new BizException(ErrorCode.BAD_REQUEST, "SSH port must be between 1 and 65535");
        }

        String username = trimToNull(usernameOverride);
        if (username == null) {
            username = trimToNull(server.getSshUsername());
        }
        if (username == null) {
            username = "root";
        }

        String credentialId = trimToNull(credentialIdOverride);
        if (credentialId == null) {
            credentialId = trimToNull(server.getSshCredentialId());
        }
        if (credentialId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Please bind an SSH credential to this server first");
        }

        String effectiveProxyId = proxyIdOverride != null ? trimToNull(proxyIdOverride) : trimToNull(server.getSshProxyId());
        DecryptedProxySpec proxy = effectiveProxyId != null ? proxyService.resolveEnabledProxySpec(effectiveProxyId) : null;
        String proxyLabel = proxy != null ? proxy.type().getValue() + "://" + proxy.host() + ":" + proxy.port() : "直连";

        SshCredentialService.DecryptedSshSecret secret = credentialService.resolveDecryptedSecret(credentialId);
        String expectedFp = resetHostKeyFingerprint ? null : trimToNull(server.getSshHostKeyFingerprint());

        return new SshConnectSpec(
                server.getId(),
                server.getName(),
                host,
                port,
                username,
                secret,
                proxy,
                proxyLabel,
                expectedFp
        );
    }

    public SshConnectSpec resolveConnectSpecForTicket(SshWsTicketStore.WsTicketPayload ticket) {
        ServerInstanceEntity server = syncService.requireServer(ticket.serverId());
        DecryptedProxySpec proxy = ticket.proxyId() != null ? proxyService.resolveEnabledProxySpec(ticket.proxyId()) : null;
        String proxyLabel = proxy != null ? proxy.type().getValue() + "://" + proxy.host() + ":" + proxy.port() : "直连";
        SshCredentialService.DecryptedSshSecret secret = credentialService.resolveDecryptedSecret(ticket.credentialId());

        return new SshConnectSpec(
                server.getId(),
                server.getName(),
                ticket.host(),
                ticket.port(),
                ticket.username(),
                secret,
                proxy,
                proxyLabel,
                trimToNull(server.getSshHostKeyFingerprint())
        );
    }

    public SshTestResult testServerConnection(
            String serverId,
            TestOverrideRequest override,
            String userId,
            String clientIp
    ) {
        long startNs = System.nanoTime();
        String proxyLabel = "直连";
        try {
            String hostOverride = override != null ? override.sshHostOverride() : null;
            Integer portOverride = override != null ? override.sshPort() : null;
            String userOverride = override != null ? override.sshUsername() : null;
            String credOverride = override != null ? override.sshCredentialId() : null;
            String proxyOverride = override != null && override.proxyOverrideProvided()
                    ? (override.sshProxyId() != null ? override.sshProxyId() : "")
                    : null;
            boolean resetFp = override != null && Boolean.TRUE.equals(override.resetHostKeyFingerprint());

            SshConnectSpec spec = resolveConnectSpec(
                    serverId,
                    hostOverride,
                    portOverride,
                    userOverride,
                    credOverride,
                    proxyOverride,
                    resetFp
            );
            proxyLabel = spec.proxyLabel();

            try (OpenedSshSession opened = openSession(spec, fp -> syncService.updateHostKeyFingerprint(serverId, fp))) {
                long latencyMs = Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
                auditService.record(
                        userId,
                        "server.ssh_tested",
                        "server",
                        serverId,
                        clientIp,
                        Map.of("reachable", true, "latencyMs", latencyMs, "proxy", spec.proxyLabel())
                );
                return new SshTestResult(
                        true,
                        latencyMs,
                        opened.hostFingerprint(),
                        opened.serverBanner(),
                        opened.proxyUsed(),
                        null
                );
            }
        } catch (Exception ex) {
            String msg = ex.getMessage() != null && !ex.getMessage().isBlank()
                    ? ex.getMessage()
                    : ex.getClass().getSimpleName();
            auditService.record(
                    userId,
                    "server.ssh_tested",
                    "server",
                    serverId,
                    clientIp,
                    Map.of("reachable", false, "proxy", proxyLabel, "error", msg)
            );
            return new SshTestResult(false, null, null, null, proxyLabel, msg);
        }
    }

    public OpenedSshSession openSession(SshConnectSpec spec, Consumer<String> onNewTofuFingerprint) {
        long connectTimeoutMs = Math.max(1000L, properties.getSsh().getConnectTimeoutMs());
        long authTimeoutMs = Math.max(1000L, properties.getSsh().getAuthTimeoutMs());

        AttributeRepository context = null;
        InetSocketAddress targetAddress;
        if (spec.proxy() != null) {
            AttributeRepository.AttributeKey<DecryptedProxySpec> key = ProxyAwareNettyIoServiceFactoryFactory.PROXY_SPEC_KEY;
            AttributeRepository.AttributeKey<?> proxyKey = key;
            context = new SingleAttributeRepository(proxyKey, spec.proxy());
            targetAddress = InetSocketAddress.createUnresolved(spec.host(), spec.port());
        } else {
            targetAddress = new InetSocketAddress(spec.host(), spec.port());
        }

        ClientSession session = null;
        try {
            session = sshClient.connect(spec.username(), targetAddress, context, null)
                    .verify(connectTimeoutMs)
                    .getSession();

            AtomicReference<String> actualFpRef = new AtomicReference<>();
            AtomicReference<String> fpErrorRef = new AtomicReference<>();

            session.setServerKeyVerifier(new ServerKeyVerifier() {
                @Override
                public boolean verifyServerKey(ClientSession clientSession, SocketAddress remoteAddress, PublicKey serverKey) {
                    String fp = KeyUtils.getFingerPrint(BuiltinDigests.sha256, serverKey);
                    actualFpRef.set(fp);
                    if (spec.expectedHostKeyFingerprint() != null && !spec.expectedHostKeyFingerprint().isBlank()) {
                        if (!spec.expectedHostKeyFingerprint().equals(fp)) {
                            fpErrorRef.set("主机公钥指纹不匹配（预期 " + spec.expectedHostKeyFingerprint()
                                    + "，实际 " + fp + "）；如已重装系统，请在 SSH 配置中重置指纹");
                            return false;
                        }
                    }
                    return true;
                }
            });

            if (SshCredentialService.AUTH_PRIVATE_KEY.equals(spec.secret().authType())
                    && spec.secret().keyPair() != null) {
                session.addPublicKeyIdentity(spec.secret().keyPair());
            } else if (spec.secret().password() != null) {
                session.addPasswordIdentity(spec.secret().password());
            }

            try {
                session.auth().verify(authTimeoutMs);
            } catch (Exception authEx) {
                if (fpErrorRef.get() != null) {
                    throw new BizException(ErrorCode.BAD_REQUEST, fpErrorRef.get());
                }
                throw authEx;
            }

            String actualFp = actualFpRef.get();
            if ((spec.expectedHostKeyFingerprint() == null || spec.expectedHostKeyFingerprint().isBlank())
                    && actualFp != null && onNewTofuFingerprint != null) {
                onNewTofuFingerprint.accept(actualFp);
            }

            String banner = session.getServerVersion();
            return new OpenedSshSession(session, actualFp, banner, spec.proxyLabel());
        } catch (BizException ex) {
            closeQuietly(session);
            throw ex;
        } catch (Exception ex) {
            closeQuietly(session);
            String detail = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
            throw new BizException(ErrorCode.BAD_REQUEST, "SSH connection failed (" + spec.proxyLabel() + "): " + detail);
        }
    }

    private static void closeQuietly(ClientSession session) {
        if (session != null) {
            try {
                session.close(true);
            } catch (Exception ignored) {
            }
        }
    }

    private static String trimToNull(String val) {
        if (val == null) {
            return null;
        }
        String t = val.trim();
        return t.isEmpty() ? null : t;
    }

    private record SingleAttributeRepository(AttributeKey<?> key, Object value) implements AttributeRepository {
        @Override
        @SuppressWarnings("unchecked")
        public <T> T getAttribute(AttributeKey<T> k) {
            return key.equals(k) ? (T) value : null;
        }

        @Override
        public int getAttributesCount() {
            return 1;
        }

        @Override
        public java.util.Collection<AttributeKey<?>> attributeKeys() {
            return java.util.Collections.singleton(key);
        }
    }

    public record SshConnectSpec(
            String serverId,
            String serverName,
            String host,
            int port,
            String username,
            SshCredentialService.DecryptedSshSecret secret,
            DecryptedProxySpec proxy,
            String proxyLabel,
            String expectedHostKeyFingerprint
    ) {
    }

    public record OpenedSshSession(
            ClientSession session,
            String hostFingerprint,
            String serverBanner,
            String proxyUsed
    ) implements AutoCloseable {
        @Override
        public void close() {
            closeQuietly(session);
        }
    }

    public record TestOverrideRequest(
            String sshHostOverride,
            Integer sshPort,
            String sshUsername,
            String sshCredentialId,
            String sshProxyId,
            boolean proxyOverrideProvided,
            Boolean resetHostKeyFingerprint
    ) {
    }

    public record SshTestResult(
            boolean reachable,
            Long latencyMs,
            String hostFingerprint,
            String serverBanner,
            String proxyUsed,
            String errorMessage
    ) {
    }
}

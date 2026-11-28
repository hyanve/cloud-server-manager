package com.cloudserver.manager.ssh;

import com.cloudserver.manager.account.entity.CloudAccountEntity;
import com.cloudserver.manager.account.mapper.CloudAccountMapper;
import com.cloudserver.manager.auth.TotpService;
import com.cloudserver.manager.compute.entity.ServerInstanceEntity;
import com.cloudserver.manager.compute.mapper.ServerInstanceMapper;
import com.cloudserver.manager.vault.VaultService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketHttpHeaders;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.client.standard.StandardWebSocketClient;
import org.springframework.web.socket.handler.TextWebSocketHandler;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class WebSshGatewayIntegrationTest {

    @TempDir
    static Path tempDir;

    private static SshServer sshServer;
    private static int sshPort;

    private static ServerSocket httpProxySocket;
    private static int httpProxyPort;

    private static ServerSocket socksProxySocket;
    private static int socksProxyPort;

    private static ExecutorService proxyExecutor;
    private static final AtomicReference<PublicKey> acceptedPublicKey = new AtomicReference<>();

    @BeforeAll
    static void startSshAndProxies() throws Exception {
        proxyExecutor = Executors.newCachedThreadPool();

        sshServer = SshServer.setUpDefaultServer();
        sshServer.setHost("127.0.0.1");
        sshServer.setPort(0);
        sshServer.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(tempDir.resolve("hostkey.ser")));
        sshServer.setPasswordAuthenticator((username, password, session) ->
                "ops".equals(username) && "ssh-pass-123".equals(password));
        sshServer.setPublickeyAuthenticator((username, key, session) -> {
            PublicKey expected = acceptedPublicKey.get();
            return "ops".equals(username) && expected != null && KeyUtils.compareKeys(expected, key);
        });
        sshServer.setShellFactory(channel -> new EchoTestShellCommand());
        sshServer.start();
        sshPort = sshServer.getPort();

        // Embedded HTTP CONNECT proxy requiring Basic auth puser:ppass
        httpProxySocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        httpProxyPort = httpProxySocket.getLocalPort();
        proxyExecutor.submit(() -> acceptLoop(httpProxySocket, WebSshGatewayIntegrationTest::handleHttpConnectClient));

        // Embedded SOCKS5 proxy requiring user/pass suser:spass
        socksProxySocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        socksProxyPort = socksProxySocket.getLocalPort();
        proxyExecutor.submit(() -> acceptLoop(socksProxySocket, WebSshGatewayIntegrationTest::handleSocks5Client));
    }

    @AfterAll
    static void stopSshAndProxies() throws Exception {
        if (sshServer != null) {
            sshServer.stop(true);
        }
        if (httpProxySocket != null) {
            httpProxySocket.close();
        }
        if (socksProxySocket != null) {
            socksProxySocket.close();
        }
        if (proxyExecutor != null) {
            proxyExecutor.shutdownNow();
        }
    }

    @DynamicPropertySource
    static void registerProps(DynamicPropertyRegistry registry) {
        registry.add("csm.data-dir", () -> tempDir.toAbsolutePath().toString());
    }

    @LocalServerPort
    private int serverPort;

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TotpService totpService;

    @Autowired
    private VaultService vaultService;

    @Autowired
    private CloudAccountMapper accountMapper;

    @Autowired
    private ServerInstanceMapper serverMapper;

    @Autowired
    private SshKeyParser sshKeyParser;

    @Test
    void shouldConnectDirectAndThroughHttpAndSocks5hProxiesVerifyTofuAndStreamWebSocketShell() throws Exception {
        String token = initAdminAndGetToken();

        // Create password & Ed25519 credentials
        String passCredId = postJson(token, "/api/v1/ssh/credentials", Map.of(
                "name", "Ops Password",
                "authType", "password",
                "defaultUsername", "ops",
                "password", "ssh-pass-123"
        )).get("data").get("id").asText();

        JsonNode genCred = postJson(token, "/api/v1/ssh/credentials/generate", Map.of(
                "name", "Ops Ed25519",
                "defaultUsername", "ops"
        )).get("data");
        String keyCredId = genCred.get("id").asText();
        String pubKeyLine = genCred.get("publicKey").asText();

        // Register authorized public key on embedded SSH server
        String[] pubParts = pubKeyLine.split("\\s+");
        org.apache.sshd.common.config.keys.AuthorizedKeyEntry entry =
                org.apache.sshd.common.config.keys.AuthorizedKeyEntry.parseAuthorizedKeyEntry(pubParts[0] + " " + pubParts[1]);
        acceptedPublicKey.set(entry.resolvePublicKey(null, null, null));

        // Create HTTP & SOCKS5h proxy profiles
        String httpProxyId = postJson(token, "/api/v1/proxies", Map.of(
                "name", "Local HTTP Proxy",
                "type", "http",
                "host", "127.0.0.1",
                "port", httpProxyPort,
                "username", "puser",
                "password", "ppass"
        )).get("data").get("id").asText();

        String socksProxyId = postJson(token, "/api/v1/proxies", Map.of(
                "name", "Local SOCKS5h Proxy",
                "type", "socks5h",
                "host", "127.0.0.1",
                "port", socksProxyPort,
                "username", "suser",
                "password", "spass"
        )).get("data").get("id").asText();

        // Insert dummy cloud account and server instance targeting embedded SSH server
        String accountId = UUID.randomUUID().toString();
        long now = System.currentTimeMillis();
        CloudAccountEntity acc = new CloudAccountEntity();
        acc.setId(accountId);
        acc.setName("Test SSH Account");
        acc.setProviderType("ph24");
        acc.setCredentialsEnc(vaultService.encryptString("cloud_accounts:" + accountId + ":cred", "{}"));
        acc.setEnabled(true);
        acc.setCreatedAt(now);
        acc.setUpdatedAt(now);
        accountMapper.insert(acc);

        String serverId = UUID.randomUUID().toString();
        ServerInstanceEntity srv = new ServerInstanceEntity();
        srv.setId(serverId);
        srv.setAccountId(accountId);
        srv.setProviderType("ph24");
        srv.setResourceKind("ph24_vps");
        srv.setRemoteId("vps_test_ssh");
        srv.setName("Local Test SSH VM");
        srv.setStatus("running");
        srv.setIpv4Public("127.0.0.1");
        srv.setSshPort(sshPort);
        srv.setSshUsername("ops");
        srv.setSshCredentialId(passCredId);
        srv.setSyncedAt(now);
        serverMapper.insert(srv);

        // 1. Direct SSH test records TOFU fingerprint
        JsonNode directTest = postJson(token, "/api/v1/servers/" + serverId + "/ssh-test", Map.of()).get("data");
        assertTrue(directTest.get("reachable").asBoolean(), "Direct SSH failed: " + directTest);
        assertEquals("直连", directTest.get("proxyUsed").asText());
        String recordedFp = directTest.get("hostFingerprint").asText();
        assertTrue(recordedFp.startsWith("SHA256:"));
        assertEquals(recordedFp, serverMapper.selectById(serverId).getSshHostKeyFingerprint());

        // 2. HTTP CONNECT proxy SSH test
        JsonNode httpProxyTest = postJson(token, "/api/v1/servers/" + serverId + "/ssh-test", Map.of(
                "sshProxyId", httpProxyId,
                "proxyOverrideProvided", true
        )).get("data");
        assertTrue(httpProxyTest.get("reachable").asBoolean(), "HTTP proxy SSH failed: " + httpProxyTest);
        assertTrue(httpProxyTest.get("proxyUsed").asText().startsWith("http://127.0.0.1:" + httpProxyPort));

        // 3. SOCKS5h proxy + Ed25519 key + domain ("localhost")
        JsonNode socksProxyTest = postJson(token, "/api/v1/servers/" + serverId + "/ssh-test", Map.of(
                "sshHostOverride", "localhost",
                "sshCredentialId", keyCredId,
                "sshProxyId", socksProxyId,
                "proxyOverrideProvided", true
        )).get("data");
        assertTrue(socksProxyTest.get("reachable").asBoolean(), "SOCKS5h proxy SSH failed: " + socksProxyTest);
        assertTrue(socksProxyTest.get("proxyUsed").asText().startsWith("socks5h://127.0.0.1:" + socksProxyPort));

        // 4. TOFU mismatch protection
        ServerInstanceEntity tampered = new ServerInstanceEntity();
        tampered.setId(serverId);
        tampered.setSshHostKeyFingerprint("SHA256:tamperedInvalidFingerprint");
        serverMapper.updateById(tampered);

        JsonNode mismatchTest = postJson(token, "/api/v1/servers/" + serverId + "/ssh-test", Map.of()).get("data");
        assertFalse(mismatchTest.get("reachable").asBoolean());
        assertTrue(mismatchTest.get("errorMessage").asText().contains("指纹不匹配"));

        // Reset TOFU fingerprint and persist Ed25519 + HTTP proxy
        putJson(token, "/api/v1/servers/" + serverId + "/ssh-config", Map.of(
                "sshPort", sshPort,
                "sshUsername", "ops",
                "sshCredentialId", keyCredId,
                "sshProxyId", httpProxyId,
                "resetHostKeyFingerprint", true
        ));

        // 5. WebSocket Gateway: Origin check + Ticket replay protection + Interactive I/O + Vault lock termination
        String ticket1 = postJson(token, "/api/v1/ssh/tickets", Map.of(
                "serverId", serverId,
                "cols", 100,
                "rows", 30
        )).get("data").get("ticket").asText();

        StandardWebSocketClient wsClient = new StandardWebSocketClient();

        // Forbidden origin must be rejected
        WebSocketHttpHeaders badOriginHeaders = new WebSocketHttpHeaders();
        badOriginHeaders.setOrigin("https://evil.attacker.example");
        assertThrows(ExecutionException.class, () -> wsClient.execute(
                new TextWebSocketHandler(),
                badOriginHeaders,
                URI.create("ws://127.0.0.1:" + serverPort + "/ws/ssh?ticket=" + ticket1)
        ).get(5, TimeUnit.SECONDS));

        // Valid connection with allowed origin
        String ticket2 = postJson(token, "/api/v1/ssh/tickets", Map.of(
                "serverId", serverId,
                "cols", 100,
                "rows", 30
        )).get("data").get("ticket").asText();

        BlockingQueue<String> messages = new LinkedBlockingQueue<>();
        CompletableFuture<CloseStatus> closedFuture = new CompletableFuture<>();
        CopyOnWriteArrayList<String> allOutputs = new CopyOnWriteArrayList<>();

        WebSocketHttpHeaders goodHeaders = new WebSocketHttpHeaders();
        goodHeaders.setOrigin("http://localhost:5173");
        WebSocketSession wsSession = wsClient.execute(new TextWebSocketHandler() {
            @Override
            protected void handleTextMessage(WebSocketSession session, TextMessage message) {
                messages.offer(message.getPayload());
                try {
                    JsonNode node = objectMapper.readTree(message.getPayload());
                    if ("output".equals(node.path("type").asText())) {
                        allOutputs.add(node.path("data").asText());
                    }
                } catch (Exception ignored) {
                }
            }

            @Override
            public void afterConnectionClosed(WebSocketSession session, CloseStatus status) {
                closedFuture.complete(status);
            }
        }, goodHeaders, URI.create("ws://127.0.0.1:" + serverPort + "/ws/ssh?ticket=" + ticket2)).get(5, TimeUnit.SECONDS);

        // Consumed ticket replay must fail
        assertThrows(ExecutionException.class, () -> wsClient.execute(
                new TextWebSocketHandler(),
                goodHeaders,
                URI.create("ws://127.0.0.1:" + serverPort + "/ws/ssh?ticket=" + ticket2)
        ).get(5, TimeUnit.SECONDS));

        // Wait for connected status
        boolean sawConnected = waitForCondition(messages, m -> m.contains("\"state\":\"connected\""), 10_000);
        assertTrue(sawConnected, "Did not receive connected status over WebSocket");

        // Send interactive UTF-8 input and resize command
        wsSession.sendMessage(new TextMessage(objectMapper.writeValueAsString(Map.of("type", "resize", "cols", 110, "rows", 40))));
        wsSession.sendMessage(new TextMessage(objectMapper.writeValueAsString(Map.of("type", "input", "data", "hello-中文终端\n"))));

        long deadline = System.currentTimeMillis() + 5000;
        while (System.currentTimeMillis() < deadline && !String.join("", allOutputs).contains("echo:hello-中文终端")) {
            Thread.sleep(50);
        }
        String joined = String.join("", allOutputs);
        assertTrue(joined.contains("WELCOME_CSM"), "Expected shell welcome banner, got: " + joined);
        assertTrue(joined.contains("echo:hello-中文终端"), "Expected echoed Chinese UTF-8 output, got: " + joined);

        // Locking the vault must force-close the active SSH WebSocket session
        postJson(token, "/api/v1/auth/vault/lock", Map.of());
        CloseStatus closeStatus = closedFuture.get(5, TimeUnit.SECONDS);
        assertNotNull(closeStatus);
    }

    private boolean waitForCondition(BlockingQueue<String> queue, java.util.function.Predicate<String> pred, long timeoutMs)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            String msg = queue.poll(100, TimeUnit.MILLISECONDS);
            if (msg != null && pred.test(msg)) {
                return true;
            }
        }
        return false;
    }

    private String initAdminAndGetToken() throws Exception {
        JsonNode initData = postJson(null, "/api/v1/setup/init-admin", Map.of(
                "username", "admin",
                "password", "MasterPassword123!"
        )).get("data");
        String setupToken = initData.get("setupToken").asText();
        String totpSecret = initData.get("totpSetup").get("secret").asText();
        String code = totpService.generateCurrentCode(totpSecret);

        postJson(null, "/api/v1/setup/bind-totp", Map.of(
                "setupToken", setupToken,
                "code", code
        ));
        return postJson(null, "/api/v1/setup/complete", Map.of(
                "setupToken", setupToken,
                "clientType", "web",
                "deviceName", "WebSshTest"
        )).get("data").get("accessToken").asText();
    }

    private JsonNode postJson(String token, String path, Object body) throws Exception {
        return exchangeJson(HttpMethod.POST, token, path, body);
    }

    private JsonNode putJson(String token, String path, Object body) throws Exception {
        return exchangeJson(HttpMethod.PUT, token, path, body);
    }

    private JsonNode exchangeJson(HttpMethod method, String token, String path, Object body) throws Exception {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        if (token != null) {
            headers.setBearerAuth(token);
        }
        ResponseEntity<String> res = restTemplate.exchange(
                path,
                method,
                new HttpEntity<>(objectMapper.writeValueAsString(body), headers),
                String.class
        );
        assertEquals(HttpStatus.OK, res.getStatusCode(), "Request failed " + path + ": " + res.getBody());
        return objectMapper.readTree(res.getBody());
    }

    private static void acceptLoop(ServerSocket serverSocket, java.util.function.Consumer<Socket> handler) {
        while (!serverSocket.isClosed()) {
            try {
                Socket client = serverSocket.accept();
                proxyExecutor.submit(() -> handler.accept(client));
            } catch (IOException e) {
                break;
            }
        }
    }

    private static void handleHttpConnectClient(Socket client) {
        try (client) {
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();
            ByteArrayOutputStream headerBuf = new ByteArrayOutputStream();
            int prev = -1;
            int b;
            while ((b = in.read()) != -1) {
                headerBuf.write(b);
                byte[] arr = headerBuf.toByteArray();
                int len = arr.length;
                if (len >= 4 && arr[len - 4] == '\r' && arr[len - 3] == '\n' && arr[len - 2] == '\r' && arr[len - 1] == '\n') {
                    break;
                }
                prev = b;
            }
            String headersStr = headerBuf.toString(StandardCharsets.ISO_8859_1);
            String expectedAuth = Base64.getEncoder().encodeToString("puser:ppass".getBytes(StandardCharsets.UTF_8));
            boolean authorized = Arrays.stream(headersStr.split("\r\n"))
                    .anyMatch(line -> line.toLowerCase(Locale.ROOT).startsWith("proxy-authorization:")
                            && line.contains("Basic " + expectedAuth));
            if (!authorized) {
                out.write("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                return;
            }
            String firstLine = headersStr.split("\r\n")[0];
            String[] parts = firstLine.split(" ");
            String[] hostPort = parts[1].split(":");
            try (Socket upstream = new Socket(hostPort[0], Integer.parseInt(hostPort[1]))) {
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                relayBothWays(client, upstream);
            }
        } catch (Exception ignored) {
        }
    }

    private static void handleSocks5Client(Socket client) {
        try (client) {
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();
            int ver = in.read();
            int nMethods = in.read();
            if (ver != 0x05 || nMethods < 0) return;
            byte[] methods = in.readNBytes(nMethods);
            out.write(new byte[]{0x05, 0x02});
            out.flush();

            // RFC 1929 auth subnegotiation
            int authVer = in.read();
            int uLen = in.read();
            String user = new String(in.readNBytes(uLen), StandardCharsets.UTF_8);
            int pLen = in.read();
            String pass = new String(in.readNBytes(pLen), StandardCharsets.UTF_8);
            if (!"suser".equals(user) || !"spass".equals(pass)) {
                out.write(new byte[]{0x01, 0x01});
                out.flush();
                return;
            }
            out.write(new byte[]{0x01, 0x00});
            out.flush();

            byte[] reqHead = in.readNBytes(4);
            if (reqHead.length < 4 || reqHead[1] != 0x01) return;
            int atyp = reqHead[3] & 0xFF;
            String targetHost;
            if (atyp == 0x01) {
                byte[] addr = in.readNBytes(4);
                targetHost = InetAddress.getByAddress(addr).getHostAddress();
            } else if (atyp == 0x03) {
                int domLen = in.read() & 0xFF;
                targetHost = new String(in.readNBytes(domLen), StandardCharsets.UTF_8);
            } else {
                return;
            }
            byte[] portBytes = in.readNBytes(2);
            int targetPort = ((portBytes[0] & 0xFF) << 8) | (portBytes[1] & 0xFF);

            try (Socket upstream = new Socket(targetHost, targetPort)) {
                out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
                out.flush();
                relayBothWays(client, upstream);
            }
        } catch (Exception ignored) {
        }
    }

    private static void relayBothWays(Socket a, Socket b) throws Exception {
        CompletableFuture<Void> f1 = CompletableFuture.runAsync(() -> copyQuietly(a, b), proxyExecutor);
        CompletableFuture<Void> f2 = CompletableFuture.runAsync(() -> copyQuietly(b, a), proxyExecutor);
        CompletableFuture.anyOf(f1, f2).get(15, TimeUnit.SECONDS);
    }

    private static void copyQuietly(Socket src, Socket dst) {
        try {
            InputStream in = src.getInputStream();
            OutputStream out = dst.getOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) {
                out.write(buf, 0, n);
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }

    private static final class EchoTestShellCommand implements Command, Runnable {
        private InputStream in;
        private OutputStream out;
        private ExitCallback exitCallback;
        private Thread thread;

        @Override
        public void setInputStream(InputStream in) {
            this.in = in;
        }

        @Override
        public void setOutputStream(OutputStream out) {
            this.out = out;
        }

        @Override
        public void setErrorStream(OutputStream err) {
        }

        @Override
        public void setExitCallback(ExitCallback callback) {
            this.exitCallback = callback;
        }

        @Override
        public void start(org.apache.sshd.server.channel.ChannelSession channel, Environment env) throws IOException {
            out.write("WELCOME_CSM\r\n".getBytes(StandardCharsets.UTF_8));
            out.flush();
            thread = new Thread(this, "test-ssh-shell");
            thread.setDaemon(true);
            thread.start();
        }

        @Override
        public void run() {
            try {
                ByteArrayOutputStream line = new ByteArrayOutputStream();
                int b;
                while ((b = in.read()) != -1) {
                    if (b == '\n' || b == '\r') {
                        String cmd = line.toString(StandardCharsets.UTF_8);
                        line.reset();
                        if (!cmd.isEmpty()) {
                            out.write(("echo:" + cmd + "\r\n").getBytes(StandardCharsets.UTF_8));
                            out.flush();
                        }
                    } else {
                        line.write(b);
                    }
                }
            } catch (IOException ignored) {
            } finally {
                if (exitCallback != null) {
                    exitCallback.onExit(0);
                }
            }
        }

        @Override
        public void destroy(org.apache.sshd.server.channel.ChannelSession channel) {
            if (thread != null) {
                thread.interrupt();
            }
        }
    }
}

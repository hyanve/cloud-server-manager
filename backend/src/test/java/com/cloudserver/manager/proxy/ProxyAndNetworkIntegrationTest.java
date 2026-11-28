package com.cloudserver.manager.proxy;

import com.cloudserver.manager.auth.TotpService;
import com.cloudserver.manager.proxy.entity.ProxyProfileEntity;
import com.cloudserver.manager.proxy.mapper.ProxyProfileMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.io.BufferedInputStream;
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
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ProxyAndNetworkIntegrationTest {

    @TempDir
    static Path tempDir;

    @DynamicPropertySource
    static void registerProps(DynamicPropertyRegistry registry) {
        registry.add("csm.data-dir", () -> tempDir.toAbsolutePath().toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TotpService totpService;

    @Autowired
    private ProxyProfileMapper proxyMapper;

    private HttpServer targetServer;
    private int targetPort;
    private ServerSocket proxySocket;
    private int proxyPort;
    private ExecutorService executor;

    @BeforeEach
    void setUp() throws Exception {
        targetServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        targetServer.createContext("/ip", exchange -> {
            byte[] resp = "{\"ip\":\"198.51.100.88\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });
        targetServer.start();
        targetPort = targetServer.getAddress().getPort();

        executor = Executors.newCachedThreadPool();
        proxySocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        proxyPort = proxySocket.getLocalPort();
        String expectedAuth = "Basic " + Base64.getEncoder().encodeToString("alice:ProxyPass!99".getBytes(StandardCharsets.UTF_8));
        executor.submit(() -> {
            while (!proxySocket.isClosed()) {
                try {
                    Socket client = proxySocket.accept();
                    executor.submit(() -> handleProxy(client, expectedAuth));
                } catch (IOException ignored) {
                    break;
                }
            }
        });
    }

    @AfterEach
    void tearDown() throws Exception {
        if (targetServer != null) targetServer.stop(0);
        if (proxySocket != null) proxySocket.close();
        if (executor != null) executor.shutdownNow();
    }

    @Test
    void proxyCrudEncryptionProbeAndNetworkEndpoints() throws Exception {
        String token = initAdminAndGetToken();
        String testUrl = "http://127.0.0.1:" + targetPort + "/ip";

        // 1. Test draft before saving
        mockMvc.perform(post("/api/v1/proxies/test-draft")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "type", "http",
                                "host", "127.0.0.1",
                                "port", proxyPort,
                                "username", "alice",
                                "password", "ProxyPass!99",
                                "testUrl", testUrl
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.reachable").value(true))
                .andExpect(jsonPath("$.data.exitIp").value("198.51.100.88"));

        // 2. Create proxy
        MvcResult createRes = mockMvc.perform(post("/api/v1/proxies")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Local Test HTTP",
                                "type", "http",
                                "host", "127.0.0.1",
                                "port", proxyPort,
                                "username", "alice",
                                "password", "ProxyPass!99"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.hasAuth").value(true))
                .andExpect(jsonPath("$.data.username").value("alice"))
                .andReturn();

        String proxyId = objectMapper.readTree(createRes.getResponse().getContentAsString())
                .get("data").get("id").asText();

        // 3. Verify credentials are encrypted in SQLite
        ProxyProfileEntity dbRow = proxyMapper.selectById(proxyId);
        assertNotNull(dbRow);
        assertNotNull(dbRow.getAuthEnc());
        String rawBytesAsString = new String(dbRow.getAuthEnc(), StandardCharsets.UTF_8);
        assertFalse(rawBytesAsString.contains("ProxyPass!99"), "Encrypted blob must not contain plaintext password");

        // 4. Test saved proxy and verify snapshot persisted
        mockMvc.perform(post("/api/v1/proxies/" + proxyId + "/test")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("testUrl", testUrl))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.reachable").value(true))
                .andExpect(jsonPath("$.data.exitIp").value("198.51.100.88"));

        mockMvc.perform(get("/api/v1/proxies")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data[0].lastTestStatus").value("SUCCESS"))
                .andExpect(jsonPath("$.data[0].lastExitIp").value("198.51.100.88"));

        // 5. Update proxy leaving password blank -> preserves stored encrypted password
        mockMvc.perform(put("/api/v1/proxies/" + proxyId)
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "name", "Local Test HTTP Renamed",
                                "type", "http",
                                "host", "127.0.0.1",
                                "port", proxyPort,
                                "username", "alice"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.name").value("Local Test HTTP Renamed"))
                .andExpect(jsonPath("$.data.hasAuth").value(true));

        mockMvc.perform(post("/api/v1/proxies/" + proxyId + "/test")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("testUrl", testUrl))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.reachable").value(true));

        // 6. Toggle & delete proxy
        mockMvc.perform(patch("/api/v1/proxies/" + proxyId + "/toggle")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("enabled", false))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.enabled").value(false));

        mockMvc.perform(delete("/api/v1/proxies/" + proxyId)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        // 7. Network endpoints
        mockMvc.perform(get("/api/v1/network/caller-ip")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Forwarded-For", "127.0.0.1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.ip").value("127.0.0.1"))
                .andExpect(jsonPath("$.data.isPrivate").value(true));

        mockMvc.perform(post("/api/v1/network/ip-geo")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("ips", List.of("127.0.0.1", "8.8.8.8")))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2));

        mockMvc.perform(get("/api/v1/network/geoip/status")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    private String initAdminAndGetToken() throws Exception {
        MvcResult initRes = mockMvc.perform(post("/api/v1/setup/init-admin")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "username", "admin",
                                "password", "MasterSecret!2026"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode initData = objectMapper.readTree(initRes.getResponse().getContentAsString()).get("data");
        String setupToken = initData.get("setupToken").asText();
        String secret = initData.get("totpSetup").get("secret").asText();

        mockMvc.perform(post("/api/v1/setup/bind-totp")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "code", totpService.generateCurrentCode(secret)
                        ))))
                .andExpect(status().isOk());

        MvcResult completeRes = mockMvc.perform(post("/api/v1/setup/complete")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "setupToken", setupToken,
                                "clientType", "web",
                                "deviceName", "JUnit"
                        ))))
                .andExpect(status().isOk())
                .andReturn();

        return objectMapper.readTree(completeRes.getResponse().getContentAsString())
                .get("data").get("accessToken").asText();
    }

    private void handleProxy(Socket client, String expectedAuth) {
        try (client) {
            BufferedInputStream in = new BufferedInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            int p1 = 0, p2 = 0, p3 = 0, b;
            while ((b = in.read()) != -1) {
                buf.write(b);
                if (p3 == '\r' && p2 == '\n' && p1 == '\r' && b == '\n') break;
                p3 = p2; p2 = p1; p1 = b;
            }
            String headerBlock = buf.toString(StandardCharsets.US_ASCII);
            if (headerBlock.isEmpty()) return;

            String[] lines = headerBlock.split("\r\n");
            String[] req = lines[0].split(" ");
            String auth = null;
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].toLowerCase().startsWith("proxy-authorization:")) {
                    auth = lines[i].substring("proxy-authorization:".length()).trim();
                }
            }
            if (!expectedAuth.equals(auth)) {
                out.write("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                return;
            }
            if ("CONNECT".equalsIgnoreCase(req[0])) {
                String[] hp = req[1].split(":");
                try (Socket upstream = new Socket(hp[0], Integer.parseInt(hp[1]))) {
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    InputStream upIn = upstream.getInputStream();
                    OutputStream upOut = upstream.getOutputStream();
                    Thread t = new Thread(() -> {
                        try {
                            in.transferTo(upOut);
                            upOut.flush();
                            upstream.shutdownOutput();
                        } catch (IOException ignored) {
                        }
                    });
                    t.start();
                    upIn.transferTo(out);
                    out.flush();
                    t.join(2000);
                }
            } else {
                URI uri = URI.create(req[1]);
                try (Socket upstream = new Socket(uri.getHost(), uri.getPort())) {
                    OutputStream upOut = upstream.getOutputStream();
                    upOut.write((req[0] + " " + uri.getRawPath() + " HTTP/1.1\r\nHost: " + uri.getHost() + "\r\nConnection: close\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
                    upOut.flush();
                    InputStream upIn = upstream.getInputStream();
                    upIn.transferTo(out);
                    out.flush();
                }
            }
        } catch (Exception ignored) {
        }
    }
}

package com.cloudserver.manager.proxy;

import com.cloudserver.manager.config.CsmProperties;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.netty.http.client.HttpClient;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class ProxyHttpClientFactoryTest {

    private ProxyHttpClientFactory factory;
    private HttpServer targetServer;
    private int targetPort;
    private ExecutorService executor;

    private ServerSocket httpProxySocket;
    private int httpProxyPort;

    private ServerSocket socksProxySocket;
    private int socksProxyPort;
    private final AtomicInteger observedSocksAtyp = new AtomicInteger(-1);
    private final AtomicReference<String> observedSocksDomain = new AtomicReference<>();

    @BeforeEach
    void setUp() throws Exception {
        CsmProperties props = new CsmProperties();
        props.getNetwork().setProxyConnectTimeoutMs(4000);
        props.getNetwork().setProxyResponseTimeoutMs(5000);
        factory = new ProxyHttpClientFactory(props);

        targetServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        targetServer.createContext("/ip", exchange -> {
            byte[] resp = "{\"ip\":\"203.0.113.42\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });
        targetServer.start();
        targetPort = targetServer.getAddress().getPort();

        executor = Executors.newCachedThreadPool();
        startHttpProxy("httpUser", "httpSecret!");
        startSocks5Proxy("socksUser", "socksSecret!");
    }

    @AfterEach
    void tearDown() throws Exception {
        factory.shutdown();
        if (targetServer != null) targetServer.stop(0);
        if (httpProxySocket != null) httpProxySocket.close();
        if (socksProxySocket != null) socksProxySocket.close();
        if (executor != null) executor.shutdownNow();
    }

    @Test
    void shouldIsolateConcurrentAuthenticatedHttpAndSocks5hProxies() throws Exception {
        DecryptedProxySpec httpSpec = new DecryptedProxySpec("p-http", ProxyType.HTTP, "127.0.0.1", httpProxyPort, "httpUser", "httpSecret!");
        DecryptedProxySpec socksSpec = new DecryptedProxySpec("p-socks", ProxyType.SOCKS5H, "127.0.0.1", socksProxyPort, "socksUser", "socksSecret!");

        HttpClient httpClient = factory.getOrCreateClient(httpSpec);
        HttpClient socksClient = factory.getOrCreateClient(socksSpec);

        CompletableFuture<String> httpFuture = CompletableFuture.supplyAsync(() ->
                factory.execute(httpClient, "GET", "http://127.0.0.1:" + targetPort + "/ip", Map.of(), null).bodyString()
        );
        CompletableFuture<String> socksFuture = CompletableFuture.supplyAsync(() ->
                factory.execute(socksClient, "GET", "http://mock.remote.test:" + targetPort + "/ip", Map.of(), null).bodyString()
        );

        assertTrue(httpFuture.get().contains("203.0.113.42"));
        assertTrue(socksFuture.get().contains("203.0.113.42"));

        // Verify SOCKS5 received domain ATYP=0x03 instead of resolving locally
        assertEquals(0x03, observedSocksAtyp.get());
        assertEquals("mock.remote.test", observedSocksDomain.get());
    }

    @Test
    void shouldRejectBadCredentialsOnBothHttpAndSocks5() {
        DecryptedProxySpec badHttp = new DecryptedProxySpec("bad-http", ProxyType.HTTP, "127.0.0.1", httpProxyPort, "httpUser", "wrong");
        assertThrows(Exception.class, () ->
                factory.executeEphemeral(badHttp, "GET", "http://127.0.0.1:" + targetPort + "/ip", Map.of(), null)
        );

        DecryptedProxySpec badSocks = new DecryptedProxySpec("bad-socks", ProxyType.SOCKS5H, "127.0.0.1", socksProxyPort, "socksUser", "wrong");
        assertThrows(Exception.class, () ->
                factory.executeEphemeral(badSocks, "GET", "http://mock.remote.test:" + targetPort + "/ip", Map.of(), null)
        );
    }

    private void startHttpProxy(String expectedUser, String expectedPass) throws IOException {
        httpProxySocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        httpProxyPort = httpProxySocket.getLocalPort();
        String expectedAuth = "Basic " + Base64.getEncoder().encodeToString((expectedUser + ":" + expectedPass).getBytes(StandardCharsets.UTF_8));

        executor.submit(() -> {
            while (!httpProxySocket.isClosed()) {
                try {
                    Socket client = httpProxySocket.accept();
                    executor.submit(() -> handleHttpProxyClient(client, expectedAuth));
                } catch (IOException ignored) {
                    break;
                }
            }
        });
    }

    private void handleHttpProxyClient(Socket client, String expectedAuth) {
        try (client) {
            BufferedInputStream in = new BufferedInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();

            String headerBlock = readHeaders(in);
            if (headerBlock.isEmpty()) return;

            String[] lines = headerBlock.split("\r\n");
            String[] requestLine = lines[0].split(" ");
            String method = requestLine[0];
            String target = requestLine[1];

            String authHeader = null;
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].toLowerCase().startsWith("proxy-authorization:")) {
                    authHeader = lines[i].substring("proxy-authorization:".length()).trim();
                }
            }

            if (!expectedAuth.equals(authHeader)) {
                out.write("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                return;
            }

            if ("CONNECT".equalsIgnoreCase(method)) {
                String[] hp = target.split(":");
                try (Socket upstream = new Socket(hp[0], Integer.parseInt(hp[1]))) {
                    out.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    pipeBidirectional(in, out, upstream);
                }
            } else {
                URI uri = URI.create(target);
                int port = uri.getPort() > 0 ? uri.getPort() : 80;
                String path = (uri.getRawPath() == null || uri.getRawPath().isEmpty()) ? "/" : uri.getRawPath();
                if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();

                try (Socket upstream = new Socket(uri.getHost(), port)) {
                    OutputStream upOut = upstream.getOutputStream();
                    StringBuilder rebuilt = new StringBuilder();
                    rebuilt.append(method).append(" ").append(path).append(" HTTP/1.1\r\n");
                    for (int i = 1; i < lines.length; i++) {
                        if (!lines[i].toLowerCase().startsWith("proxy-authorization:")
                                && !lines[i].toLowerCase().startsWith("proxy-connection:")) {
                            rebuilt.append(lines[i]).append("\r\n");
                        }
                    }
                    rebuilt.append("Connection: close\r\n\r\n");
                    upOut.write(rebuilt.toString().getBytes(StandardCharsets.US_ASCII));
                    upOut.flush();
                    upstream.getInputStream().transferTo(out);
                    out.flush();
                }
            }
        } catch (Exception ignored) {
        }
    }

    private String readHeaders(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int prev1 = 0, prev2 = 0, prev3 = 0;
        int b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            if (prev3 == '\r' && prev2 == '\n' && prev1 == '\r' && b == '\n') {
                break;
            }
            prev3 = prev2;
            prev2 = prev1;
            prev1 = b;
        }
        return buf.toString(StandardCharsets.US_ASCII);
    }

    private void startSocks5Proxy(String expectedUser, String expectedPass) throws IOException {
        socksProxySocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        socksProxyPort = socksProxySocket.getLocalPort();

        executor.submit(() -> {
            while (!socksProxySocket.isClosed()) {
                try {
                    Socket client = socksProxySocket.accept();
                    executor.submit(() -> handleSocks5Client(client, expectedUser, expectedPass));
                } catch (IOException ignored) {
                    break;
                }
            }
        });
    }

    private void handleSocks5Client(Socket client, String expectedUser, String expectedPass) {
        try (client) {
            DataInputStream in = new DataInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();

            int ver = in.readUnsignedByte();
            int nMethods = in.readUnsignedByte();
            in.readNBytes(nMethods);
            if (ver != 5) return;

            // Require username/password auth (0x02)
            out.write(new byte[]{0x05, 0x02});
            out.flush();

            // RFC 1929 auth sub-negotiation
            int authVer = in.readUnsignedByte();
            int uLen = in.readUnsignedByte();
            String user = new String(in.readNBytes(uLen), StandardCharsets.UTF_8);
            int pLen = in.readUnsignedByte();
            String pass = new String(in.readNBytes(pLen), StandardCharsets.UTF_8);

            if (authVer != 1 || !expectedUser.equals(user) || !expectedPass.equals(pass)) {
                out.write(new byte[]{0x01, 0x01});
                out.flush();
                return;
            }
            out.write(new byte[]{0x01, 0x00});
            out.flush();

            // Connect request
            in.readUnsignedByte(); // VER
            in.readUnsignedByte(); // CMD
            in.readUnsignedByte(); // RSV
            int atyp = in.readUnsignedByte();
            observedSocksAtyp.set(atyp);

            if (atyp == 0x03) {
                int len = in.readUnsignedByte();
                observedSocksDomain.set(new String(in.readNBytes(len), StandardCharsets.UTF_8));
            } else if (atyp == 0x01) {
                in.readNBytes(4);
            } else if (atyp == 0x04) {
                in.readNBytes(16);
            }
            int port = in.readUnsignedShort();

            try (Socket upstream = new Socket("127.0.0.1", port)) {
                out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0});
                out.flush();
                pipeBidirectional(in, out, upstream);
            }
        } catch (Exception ignored) {
        }
    }

    private void pipeBidirectional(InputStream clientIn, OutputStream clientOut, Socket upstream) throws Exception {
        InputStream upIn = upstream.getInputStream();
        OutputStream upOut = upstream.getOutputStream();
        Thread t = new Thread(() -> {
            try {
                clientIn.transferTo(upOut);
                upOut.flush();
                upstream.shutdownOutput();
            } catch (IOException ignored) {
            }
        });
        t.start();
        try {
            upIn.transferTo(clientOut);
            clientOut.flush();
        } catch (IOException ignored) {
        }
        t.join(2000);
    }
}

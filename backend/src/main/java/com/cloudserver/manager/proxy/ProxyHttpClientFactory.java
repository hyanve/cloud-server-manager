package com.cloudserver.manager.proxy;

import com.cloudserver.manager.config.CsmProperties;
import io.netty.channel.ChannelOption;
import io.netty.handler.codec.http.HttpMethod;
import jakarta.annotation.PreDestroy;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;
import reactor.netty.resources.ConnectionProvider;
import reactor.netty.transport.ProxyProvider;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class ProxyHttpClientFactory {

    private final CsmProperties properties;
    private final ConnectionProvider directProvider;
    private final HttpClient directClient;
    private final Map<String, ManagedProxyClient> pool = new ConcurrentHashMap<>();

    public ProxyHttpClientFactory(CsmProperties properties) {
        this.properties = properties;
        this.directProvider = ConnectionProvider.builder("csm-direct")
                .maxConnections(64)
                .maxIdleTime(Duration.ofSeconds(30))
                .build();
        this.directClient = configureTimeouts(HttpClient.create(directProvider));
    }

    public HttpClient getDirectClient() {
        return directClient;
    }

    public HttpClient getOrCreateClient(DecryptedProxySpec spec) {
        if (spec == null) {
            return directClient;
        }
        ManagedProxyClient managed = pool.computeIfAbsent(spec.id(), id -> {
            ConnectionProvider provider = ConnectionProvider.builder("csm-proxy-" + id)
                    .maxConnections(32)
                    .maxIdleTime(Duration.ofSeconds(30))
                    .build();
            HttpClient client = buildClient(spec, provider);
            return new ManagedProxyClient(provider, client);
        });
        return managed.httpClient();
    }

    public void evict(String proxyId) {
        if (proxyId == null) {
            return;
        }
        ManagedProxyClient removed = pool.remove(proxyId);
        if (removed != null) {
            removed.dispose();
        }
    }

    public ProxyHttpResponse executeEphemeral(
            DecryptedProxySpec spec,
            String method,
            String url,
            Map<String, String> headers,
            byte[] body
    ) {
        HttpClient client = buildClient(spec, ConnectionProvider.newConnection());
        return execute(client, method, url, headers, body);
    }

    public ProxyHttpResponse execute(
            HttpClient client,
            String method,
            String url,
            Map<String, String> headers,
            byte[] body
    ) {
        long connectMs = Math.max(1000L, properties.getNetwork().getProxyConnectTimeoutMs());
        long responseMs = Math.max(1000L, properties.getNetwork().getProxyResponseTimeoutMs());
        Duration totalTimeout = Duration.ofMillis(connectMs + responseMs + 2000L);

        HttpClient configured = client;
        if (headers != null && !headers.isEmpty()) {
            configured = configured.headers(h -> headers.forEach(h::set));
        }

        HttpMethod httpMethod = HttpMethod.valueOf(method.toUpperCase(Locale.ROOT));
        HttpClient.RequestSender sender = configured.request(httpMethod).uri(url);

        HttpClient.ResponseReceiver<?> receiver = (body != null && body.length > 0)
                ? sender.send((req, out) -> out.sendByteArray(Mono.just(body)))
                : sender;

        ProxyHttpResponse response = receiver
                .responseSingle((res, buf) -> buf.asByteArray()
                        .defaultIfEmpty(new byte[0])
                        .map(bytes -> {
                            Map<String, String> respHeaders = new LinkedHashMap<>();
                            res.responseHeaders().forEach(entry -> respHeaders.put(entry.getKey(), entry.getValue()));
                            return new ProxyHttpResponse(res.status().code(), respHeaders, bytes);
                        }))
                .block(totalTimeout);

        if (response == null) {
            throw new IllegalStateException("Empty response from target URL");
        }
        return response;
    }

    @PreDestroy
    public void shutdown() {
        pool.values().forEach(ManagedProxyClient::dispose);
        pool.clear();
        directProvider.disposeLater().subscribe();
    }

    private HttpClient buildClient(DecryptedProxySpec spec, ConnectionProvider provider) {
        HttpClient base = configureTimeouts(HttpClient.create(provider));
        if (spec == null) {
            return base;
        }
        long connectTimeoutMs = Math.max(1000L, properties.getNetwork().getProxyConnectTimeoutMs());
        ProxyProvider.Proxy proxyKind = spec.type() == ProxyType.SOCKS5H
                ? ProxyProvider.Proxy.SOCKS5
                : ProxyProvider.Proxy.HTTP;

        return base.proxy(p -> {
            ProxyProvider.Builder builder = p.type(proxyKind)
                    .host(spec.host())
                    .port(spec.port())
                    .connectTimeoutMillis(connectTimeoutMs);
            if (spec.hasAuth()) {
                builder.username(spec.username())
                        .password(u -> spec.password());
            }
        });
    }

    private HttpClient configureTimeouts(HttpClient client) {
        int connectTimeoutMs = Math.max(1000, properties.getNetwork().getProxyConnectTimeoutMs());
        int responseTimeoutMs = Math.max(1000, properties.getNetwork().getProxyResponseTimeoutMs());
        return client
                .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, connectTimeoutMs)
                .responseTimeout(Duration.ofMillis(responseTimeoutMs))
                .followRedirect(true);
    }

    private record ManagedProxyClient(ConnectionProvider connectionProvider, HttpClient httpClient) {
        void dispose() {
            connectionProvider.disposeLater().subscribe();
        }
    }

    public record ProxyHttpResponse(int statusCode, Map<String, String> headers, byte[] body) {
        public String bodyString() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }
}

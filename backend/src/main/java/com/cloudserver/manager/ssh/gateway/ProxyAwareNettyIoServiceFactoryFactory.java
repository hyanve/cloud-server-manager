package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.proxy.DecryptedProxySpec;
import com.cloudserver.manager.proxy.ProxyType;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.proxy.HttpProxyHandler;
import io.netty.handler.proxy.ProxyHandler;
import io.netty.handler.proxy.Socks5ProxyHandler;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.resolver.NoopAddressResolverGroup;
import io.netty.util.concurrent.GenericFutureListener;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.FactoryManager;
import org.apache.sshd.common.future.CancelFuture;
import org.apache.sshd.common.io.DefaultIoConnectFuture;
import org.apache.sshd.common.io.IoConnectFuture;
import org.apache.sshd.common.io.IoConnector;
import org.apache.sshd.common.io.IoHandler;
import org.apache.sshd.common.io.IoServiceEventListener;
import org.apache.sshd.common.io.IoServiceFactory;
import org.apache.sshd.core.CoreModuleProperties;
import org.apache.sshd.netty.NettyIoConnector;
import org.apache.sshd.netty.NettyIoServiceFactory;
import org.apache.sshd.netty.NettyIoServiceFactoryFactory;
import org.apache.sshd.netty.NettyIoSession;

import javax.net.ssl.SSLException;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Duration;

/**
 * Per-connection proxy-aware Netty transport factory for Apache MINA SSHD.
 * When {@link #PROXY_SPEC_KEY} is attached to the connection context {@link AttributeRepository},
 * inserts a Netty HTTP/HTTPS CONNECT or SOCKS5h {@link ProxyHandler} before SSHD's session adapter.
 */
public class ProxyAwareNettyIoServiceFactoryFactory extends NettyIoServiceFactoryFactory {

    public static final AttributeRepository.AttributeKey<DecryptedProxySpec> PROXY_SPEC_KEY =
            new AttributeRepository.AttributeKey<>();

    private final long defaultConnectTimeoutMs;

    public ProxyAwareNettyIoServiceFactoryFactory(EventLoopGroup eventLoopGroup, long defaultConnectTimeoutMs) {
        super(eventLoopGroup);
        this.defaultConnectTimeoutMs = Math.max(1000L, defaultConnectTimeoutMs);
    }

    @Override
    public IoServiceFactory create(FactoryManager manager) {
        IoServiceFactory factory = new ProxyAwareNettyIoServiceFactory(manager, eventLoopGroup, defaultConnectTimeoutMs);
        factory.setIoServiceEventListener(manager.getIoServiceEventListener());
        return factory;
    }

    private static class ProxyAwareNettyIoServiceFactory extends NettyIoServiceFactory {

        private final long defaultConnectTimeoutMs;

        ProxyAwareNettyIoServiceFactory(
                FactoryManager manager,
                EventLoopGroup eventLoopGroup,
                long defaultConnectTimeoutMs
        ) {
            super(manager, eventLoopGroup);
            this.defaultConnectTimeoutMs = defaultConnectTimeoutMs;
        }

        @Override
        public IoConnector createConnector(IoHandler handler) {
            ProxyAwareNettyIoConnector connector = new ProxyAwareNettyIoConnector(
                    this,
                    handler,
                    this.eventLoopGroup,
                    this.manager,
                    defaultConnectTimeoutMs
            );
            connector.setIoServiceEventListener(getIoServiceEventListener());
            return connector;
        }
    }

    private static class ProxyAwareNettyIoConnector extends NettyIoConnector {

        private final EventLoopGroup eventLoopGroup;
        private final FactoryManager manager;
        private final long defaultConnectTimeoutMs;

        ProxyAwareNettyIoConnector(
                NettyIoServiceFactory factory,
                IoHandler handler,
                EventLoopGroup eventLoopGroup,
                FactoryManager manager,
                long defaultConnectTimeoutMs
        ) {
            super(factory, handler);
            this.eventLoopGroup = eventLoopGroup;
            this.manager = manager;
            this.defaultConnectTimeoutMs = defaultConnectTimeoutMs;
        }

        @Override
        public IoConnectFuture connect(
                SocketAddress address,
                AttributeRepository context,
                SocketAddress localAddress
        ) {
            DecryptedProxySpec proxy = context != null ? context.getAttribute(PROXY_SPEC_KEY) : null;
            if (proxy == null) {
                return super.connect(address, context, localAddress);
            }

            IoConnectFuture future = new DefaultIoConnectFuture(address, null);
            long timeoutMs = CoreModuleProperties.IO_CONNECT_TIMEOUT.get(manager)
                    .map(Duration::toMillis)
                    .filter(ms -> ms > 0 && ms <= Integer.MAX_VALUE)
                    .orElse(defaultConnectTimeoutMs);

            Bootstrap bootstrap = new Bootstrap()
                    .group(eventLoopGroup)
                    .channel(NioSocketChannel.class)
                    .resolver(NoopAddressResolverGroup.INSTANCE)
                    .attr(CONNECT_FUTURE_KEY, future)
                    .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, (int) timeoutMs)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) throws Exception {
                            IoServiceEventListener listener = getIoServiceEventListener();
                            SocketAddress local = ch.localAddress();
                            SocketAddress remote = ch.remoteAddress();
                            try {
                                if (listener != null) {
                                    listener.connectionEstablished(ProxyAwareNettyIoConnector.this, local, context, remote);
                                }
                                ProxyAwareNettyIoSession session = new ProxyAwareNettyIoSession(ProxyAwareNettyIoConnector.this, handler, remote);
                                if (context != null) {
                                    session.setAttribute(AttributeRepository.class, context);
                                }

                                ChannelPipeline pipeline = ch.pipeline();
                                if (proxy.type() == ProxyType.HTTPS) {
                                    try {
                                        pipeline.addLast("proxy-tls", SslContextBuilder.forClient()
                                                .build()
                                                .newHandler(ch.alloc(), proxy.host(), proxy.port()));
                                    } catch (SSLException e) {
                                        throw new IllegalStateException("Failed to initialize TLS for HTTPS proxy", e);
                                    }
                                }

                                ProxyHandler proxyHandler = buildProxyHandler(proxy, timeoutMs);
                                proxyHandler.connectFuture().addListener((GenericFutureListener<io.netty.util.concurrent.Future<io.netty.channel.Channel>>) f -> {
                                    if (!f.isSuccess()) {
                                        Throwable cause = f.cause() != null
                                                ? f.cause()
                                                : new IllegalStateException("Proxy tunnel handshake failed");
                                        future.setException(cause);
                                        ch.close();
                                    }
                                });
                                pipeline.addLast("proxy-handler", proxyHandler);
                                pipeline.addLast("sshd-adapter", session.pipelineAdapter());
                            } catch (Exception e) {
                                if (listener != null) {
                                    try {
                                        listener.abortEstablishedConnection(ProxyAwareNettyIoConnector.this, local, context, remote, e);
                                    } catch (Exception ignored) {
                                    }
                                }
                                future.setException(e);
                                throw e;
                            }
                        }
                    });

            ChannelFuture connectChannelFuture = localAddress != null
                    ? bootstrap.connect(address, localAddress)
                    : bootstrap.connect(address);

            future.addListener(f -> {
                if (f.isCanceled()) {
                    if (connectChannelFuture.cancel(true) || connectChannelFuture.isCancelled()) {
                        CancelFuture cancel = f.getCancellation();
                        if (cancel != null) {
                            cancel.setCanceled();
                        }
                    }
                }
            });

            connectChannelFuture.addListener((ChannelFuture cf) -> {
                Throwable cause = cf.cause();
                if (cause != null) {
                    future.setException(cause);
                } else if (cf.isCancelled()) {
                    CancelFuture cancel = future.cancel();
                    if (cancel != null) {
                        cancel.setCanceled();
                    }
                }
            });

            return future;
        }

        private static ProxyHandler buildProxyHandler(DecryptedProxySpec proxy, long timeoutMs) {
            InetSocketAddress proxyAddr = new InetSocketAddress(proxy.host(), proxy.port());
            ProxyHandler handler;
            if (proxy.type() == ProxyType.SOCKS5H) {
                handler = proxy.hasAuth()
                        ? new Socks5ProxyHandler(proxyAddr, proxy.username(), proxy.password())
                        : new Socks5ProxyHandler(proxyAddr);
            } else {
                handler = proxy.hasAuth()
                        ? new HttpProxyHandler(proxyAddr, proxy.username(), proxy.password())
                        : new HttpProxyHandler(proxyAddr);
            }
            handler.setConnectTimeoutMillis(timeoutMs);
            return handler;
        }
    }

    private static class ProxyAwareNettyIoSession extends NettyIoSession {

        ProxyAwareNettyIoSession(ProxyAwareNettyIoConnector connector, IoHandler handler, SocketAddress acceptanceAddress) {
            super(connector, handler, acceptanceAddress);
        }

        ChannelInboundHandlerAdapter pipelineAdapter() {
            return this.adapter;
        }
    }
}

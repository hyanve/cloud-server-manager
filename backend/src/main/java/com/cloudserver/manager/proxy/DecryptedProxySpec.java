package com.cloudserver.manager.proxy;

public record DecryptedProxySpec(
        String id,
        ProxyType type,
        String host,
        int port,
        String username,
        String password
) {
    public boolean hasAuth() {
        return username != null && !username.isEmpty() && password != null;
    }
}

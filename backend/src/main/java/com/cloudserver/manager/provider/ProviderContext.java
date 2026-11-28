package com.cloudserver.manager.provider;

import java.util.List;
import java.util.Map;

public record ProviderContext(
        String accountId,
        ProviderType providerType,
        String proxyId,
        Map<String, String> credentials,
        Map<String, Object> scope
) {
    public String credential(String key) {
        return credentials != null ? credentials.get(key) : null;
    }

    public String scopeString(String key) {
        if (scope == null) return null;
        Object val = scope.get(key);
        return val != null ? String.valueOf(val) : null;
    }

    @SuppressWarnings("unchecked")
    public List<String> scopeStringList(String key) {
        if (scope == null) return List.of();
        Object val = scope.get(key);
        if (val instanceof List<?> list) {
            return list.stream().map(String::valueOf).toList();
        }
        return List.of();
    }
}

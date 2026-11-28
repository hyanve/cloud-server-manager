package com.cloudserver.manager.proxy;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;

import java.util.Locale;

public enum ProxyType {
    HTTP("http"),
    HTTPS("https"),
    SOCKS5H("socks5h");

    private final String value;

    ProxyType(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static ProxyType fromValue(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Proxy type is required");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        for (ProxyType type : values()) {
            if (type.value.equals(normalized)) {
                return type;
            }
        }
        throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported proxy type: " + raw + " (allowed: http, https, socks5h)");
    }
}

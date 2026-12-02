package com.cloudserver.manager.provider;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;

import java.util.Locale;

public enum ProviderType {
    PH24("ph24"),
    ALIYUN_ECS("aliyun_ecs"),
    GCP("gcp");

    private final String value;

    ProviderType(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static ProviderType fromValue(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Provider type is required");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        for (ProviderType t : values()) {
            if (t.value.equals(normalized)) {
                return t;
            }
        }
        throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported provider type: " + raw);
    }
}

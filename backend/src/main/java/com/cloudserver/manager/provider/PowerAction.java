package com.cloudserver.manager.provider;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;

import java.util.Locale;

public enum PowerAction {
    START("start"),
    STOP("stop"),
    FORCE_STOP("force_stop"),
    REBOOT("reboot");

    private final String value;

    PowerAction(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static PowerAction fromValue(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Power action is required");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        for (PowerAction action : values()) {
            if (action.value.equals(normalized)) {
                return action;
            }
        }
        throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported power action: " + raw);
    }
}

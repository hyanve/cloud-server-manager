package com.cloudserver.manager.common;

public record ApiResponse<T>(
        boolean success,
        String code,
        String message,
        T data,
        long timestamp
) {

    public static <T> ApiResponse<T> ok(T data) {
        return new ApiResponse<>(true, "OK", "success", data, System.currentTimeMillis());
    }

    public static ApiResponse<Void> ok() {
        return new ApiResponse<>(true, "OK", "success", null, System.currentTimeMillis());
    }

    public static <T> ApiResponse<T> error(String code, String message) {
        return new ApiResponse<>(false, code, message, null, System.currentTimeMillis());
    }
}

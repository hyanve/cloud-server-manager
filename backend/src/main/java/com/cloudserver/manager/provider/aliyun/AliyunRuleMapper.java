package com.cloudserver.manager.provider.aliyun;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;

import java.util.Locale;
import java.util.Set;

public final class AliyunRuleMapper {

    private static final Set<String> PORTLESS_PROTOCOLS = Set.of("icmp", "icmpv6", "gre", "all");

    private AliyunRuleMapper() {
    }

    public static String toAliyunProtocol(String rawProtocol) {
        if (rawProtocol == null || rawProtocol.isBlank()) {
            return "all";
        }
        String p = rawProtocol.trim().toLowerCase(Locale.ROOT);
        return switch (p) {
            case "tcp", "udp", "icmp", "icmpv6", "gre", "all" -> p;
            default -> throw new BizException(ErrorCode.BAD_REQUEST, "Unsupported Aliyun protocol: " + rawProtocol);
        };
    }

    public static String fromAliyunProtocol(String aliyunProto) {
        if (aliyunProto == null || aliyunProto.isBlank()) {
            return "all";
        }
        return aliyunProto.trim().toLowerCase(Locale.ROOT);
    }

    public static String toAliyunPortRange(String protocol, String rawPortRange) {
        String normProto = toAliyunProtocol(protocol);
        if (PORTLESS_PROTOCOLS.contains(normProto)) {
            return "-1/-1";
        }
        if (rawPortRange == null || rawPortRange.isBlank() || "all".equalsIgnoreCase(rawPortRange.trim()) || "-1/-1".equals(rawPortRange.trim())) {
            return "-1/-1";
        }
        String trimmed = rawPortRange.trim();
        if (trimmed.matches("^\\d{1,5}$")) {
            int p = Integer.parseInt(trimmed);
            validatePort(p);
            return p + "/" + p;
        }
        if (trimmed.matches("^\\d{1,5}[-/]\\d{1,5}$")) {
            String[] parts = trimmed.split("[-/]");
            int min = Integer.parseInt(parts[0]);
            int max = Integer.parseInt(parts[1]);
            validatePort(min);
            validatePort(max);
            if (min > max) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Port range min cannot exceed max: " + trimmed);
            }
            return min + "/" + max;
        }
        throw new BizException(ErrorCode.BAD_REQUEST, "Invalid port range for Aliyun: " + rawPortRange);
    }

    public static String fromAliyunPortRange(String aliyunPortRange) {
        if (aliyunPortRange == null || aliyunPortRange.isBlank() || "-1/-1".equals(aliyunPortRange.trim())) {
            return "all";
        }
        String trimmed = aliyunPortRange.trim();
        String[] parts = trimmed.split("/");
        if (parts.length == 2 && parts[0].equals(parts[1])) {
            return parts[0];
        }
        if (parts.length == 2) {
            return parts[0] + "-" + parts[1];
        }
        return trimmed;
    }

    public static String toAliyunPolicy(String action) {
        if ("drop".equalsIgnoreCase(action)) {
            return "drop";
        }
        return "accept";
    }

    public static String fromAliyunPolicy(String policy) {
        if ("drop".equalsIgnoreCase(policy)) {
            return "drop";
        }
        return "allow";
    }

    public static String fromAliyunDirection(String direction) {
        if ("egress".equalsIgnoreCase(direction)) {
            return "outbound";
        }
        return "inbound";
    }

    public static boolean isOutbound(String direction) {
        return "outbound".equalsIgnoreCase(direction) || "egress".equalsIgnoreCase(direction);
    }

    public static boolean isIpv6Cidr(String cidr) {
        return cidr != null && cidr.contains(":");
    }

    private static void validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Port must be between 1 and 65535: " + port);
        }
    }
}

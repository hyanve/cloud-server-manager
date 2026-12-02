package com.cloudserver.manager.provider.gcp;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/**
 * Parses and validates Google Cloud Service Account JSON credentials.
 */
public final class GcpServiceAccountParser {

    public static final String DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token";

    private GcpServiceAccountParser() {
    }

    public static ParsedServiceAccount parse(ObjectMapper objectMapper, String rawJson) {
        if (rawJson == null || rawJson.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account JSON is required");
        }
        JsonNode root;
        try {
            root = objectMapper.readTree(rawJson.trim());
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid GCP Service Account JSON format");
        }
        if (!root.isObject()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account JSON must be a JSON object");
        }

        String type = textOrNull(root, "type");
        if (!"service_account".equals(type)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP JSON credential type must be 'service_account'");
        }

        String clientEmail = textOrNull(root, "client_email");
        if (clientEmail == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account JSON is missing 'client_email'");
        }

        String privateKey = textOrNull(root, "private_key");
        if (privateKey == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account JSON is missing 'private_key'");
        }

        // Validate PKCS#8 RSA key eagerly so invalid keys fail fast on save/test
        parsePrivateKey(privateKey);

        String projectId = textOrNull(root, "project_id");
        String privateKeyId = textOrNull(root, "private_key_id");
        String tokenUri = textOrNull(root, "token_uri");
        if (tokenUri == null) {
            tokenUri = DEFAULT_TOKEN_URI;
        }

        return new ParsedServiceAccount(projectId, clientEmail, privateKey, privateKeyId, tokenUri);
    }

    public static RSAPrivateKey parsePrivateKey(String pem) {
        if (pem == null || pem.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "GCP Service Account private_key is empty");
        }
        String normalized = pem.replace("\\n", "\n");
        String base64Body = normalized
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        if (base64Body.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid GCP Service Account PKCS#8 private key");
        }
        try {
            byte[] der = Base64.getDecoder().decode(base64Body);
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
            return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(spec);
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Failed to parse GCP Service Account RSA private key: " + e.getMessage());
        }
    }

    private static String textOrNull(JsonNode node, String field) {
        if (node == null || !node.hasNonNull(field)) {
            return null;
        }
        String val = node.get(field).asText();
        if (val == null || val.isBlank()) {
            return null;
        }
        return val.trim();
    }

    public record ParsedServiceAccount(
            String projectId,
            String clientEmail,
            String privateKey,
            String privateKeyId,
            String tokenUri
    ) {
    }
}

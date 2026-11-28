package com.cloudserver.manager.auth;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

@Service
public class TotpService {

    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final long STEP_SECONDS = 30L;
    private static final int DIGITS = 6;
    private static final int ALLOWED_DRIFT_WINDOWS = 1;

    private final SecureRandom secureRandom = new SecureRandom();
    private final ObjectMapper objectMapper;

    public TotpService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public String generateBase32Secret() {
        byte[] bytes = new byte[20];
        secureRandom.nextBytes(bytes);
        return encodeBase32(bytes);
    }

    public String buildOtpAuthUri(String issuer, String username, String base32Secret) {
        String label = urlEncode(issuer) + ":" + urlEncode(username);
        return "otpauth://totp/" + label
                + "?secret=" + base32Secret
                + "&issuer=" + urlEncode(issuer)
                + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + STEP_SECONDS;
    }

    public String generateCurrentCode(String base32Secret) {
        return generateCode(base32Secret, currentWindow());
    }

    public String generateCode(String base32Secret, long timeWindow) {
        byte[] key = decodeBase32(base32Secret);
        byte[] data = ByteBuffer.allocate(8).putLong(timeWindow).array();
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(data);

            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % 1_000_000;
            return String.format(Locale.ROOT, "%06d", otp);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA1 failed", e);
        }
    }

    /**
     * Verifies a 6-digit TOTP code against current window +/- 1 step and prevents replay
     * within the same or older window.
     *
     * @return matched window number if valid, or null if invalid/replayed
     */
    public Long verifyCode(String base32Secret, String code, Long lastUsedWindow) {
        if (base32Secret == null || code == null) {
            return null;
        }
        String normalized = code.trim();
        if (!normalized.matches("\\d{6}")) {
            return null;
        }

        long nowWindow = currentWindow();
        for (int delta = -ALLOWED_DRIFT_WINDOWS; delta <= ALLOWED_DRIFT_WINDOWS; delta++) {
            long candidateWindow = nowWindow + delta;
            if (lastUsedWindow != null && candidateWindow <= lastUsedWindow) {
                continue;
            }
            String expected = generateCode(base32Secret, candidateWindow);
            if (MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    normalized.getBytes(StandardCharsets.UTF_8)
            )) {
                return candidateWindow;
            }
        }
        return null;
    }

    public long currentWindow() {
        return (System.currentTimeMillis() / 1000L) / STEP_SECONDS;
    }

    public List<String> generateRecoveryCodes(int count) {
        List<String> codes = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            StringBuilder sb = new StringBuilder(14);
            for (int j = 0; j < 12; j++) {
                if (j > 0 && j % 4 == 0) {
                    sb.append('-');
                }
                sb.append(RECOVERY_ALPHABET.charAt(secureRandom.nextInt(RECOVERY_ALPHABET.length())));
            }
            codes.add(sb.toString());
        }
        return codes;
    }

    public String hashRecoveryCodes(List<String> plaintextCodes) {
        List<RecoveryCodeEntry> entries = new ArrayList<>(plaintextCodes.size());
        for (String code : plaintextCodes) {
            byte[] salt = new byte[16];
            secureRandom.nextBytes(salt);
            String saltB64 = Base64.getEncoder().encodeToString(salt);
            String hashB64 = hashRecovery(salt, normalizeRecoveryCode(code));
            entries.add(new RecoveryCodeEntry(saltB64, hashB64, false));
        }
        try {
            return objectMapper.writeValueAsString(entries);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize recovery codes", e);
        }
    }

    public int countRemainingRecoveryCodes(String recoveryCodesJson) {
        if (recoveryCodesJson == null || recoveryCodesJson.isBlank()) {
            return 0;
        }
        try {
            List<RecoveryCodeEntry> entries = objectMapper.readValue(recoveryCodesJson, new TypeReference<>() {});
            int count = 0;
            for (RecoveryCodeEntry entry : entries) {
                if (!entry.used()) {
                    count++;
                }
            }
            return count;
        } catch (JsonProcessingException e) {
            return 0;
        }
    }

    /**
     * Attempts to consume a single-use recovery code.
     *
     * @return updated recoveryCodesJson if matched, or null if invalid/already used
     */
    public String consumeRecoveryCode(String recoveryCodesJson, String inputCode) {
        if (recoveryCodesJson == null || recoveryCodesJson.isBlank() || inputCode == null || inputCode.isBlank()) {
            return null;
        }
        String normalized = normalizeRecoveryCode(inputCode);
        try {
            List<RecoveryCodeEntry> entries = objectMapper.readValue(recoveryCodesJson, new TypeReference<>() {});
            List<RecoveryCodeEntry> updated = new ArrayList<>(entries.size());
            boolean matched = false;
            for (RecoveryCodeEntry entry : entries) {
                if (!matched && !entry.used()) {
                    byte[] salt = Base64.getDecoder().decode(entry.salt());
                    String candidateHash = hashRecovery(salt, normalized);
                    if (MessageDigest.isEqual(
                            candidateHash.getBytes(StandardCharsets.UTF_8),
                            entry.hash().getBytes(StandardCharsets.UTF_8)
                    )) {
                        matched = true;
                        updated.add(new RecoveryCodeEntry(entry.salt(), entry.hash(), true));
                        continue;
                    }
                }
                updated.add(entry);
            }
            return matched ? objectMapper.writeValueAsString(updated) : null;
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private String normalizeRecoveryCode(String code) {
        return code.trim().replace("-", "").replace(" ", "").toUpperCase(Locale.ROOT);
    }

    private String hashRecovery(byte[] salt, String normalizedCode) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(salt);
            digest.update(normalizedCode.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    private String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private String encodeBase32(byte[] data) {
        StringBuilder result = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                int index = (buffer >> (bitsLeft - 5)) & 0x1F;
                result.append(BASE32_ALPHABET.charAt(index));
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) {
            int index = (buffer << (5 - bitsLeft)) & 0x1F;
            result.append(BASE32_ALPHABET.charAt(index));
        }
        return result.toString();
    }

    private byte[] decodeBase32(String base32) {
        String clean = base32.trim().replace("=", "").replace(" ", "").toUpperCase(Locale.ROOT);
        ByteBuffer out = ByteBuffer.allocate((clean.length() * 5) / 8 + 1);
        int buffer = 0;
        int bitsLeft = 0;
        for (int i = 0; i < clean.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(clean.charAt(i));
            if (val < 0) {
                throw new IllegalArgumentException("Invalid Base32 character");
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out.put((byte) ((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }
        byte[] result = new byte[out.position()];
        out.flip();
        out.get(result);
        return result;
    }

    public record RecoveryCodeEntry(String salt, String hash, boolean used) {
    }
}

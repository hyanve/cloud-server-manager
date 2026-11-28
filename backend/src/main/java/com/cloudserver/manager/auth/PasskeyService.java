package com.cloudserver.manager.auth;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.cloudserver.manager.auth.entity.UserEntity;
import com.cloudserver.manager.auth.entity.UserPasskeyEntity;
import com.cloudserver.manager.auth.mapper.UserPasskeyMapper;
import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import com.cloudserver.manager.config.CsmProperties;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.webauthn4j.WebAuthnManager;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.credential.CredentialRecord;
import com.webauthn4j.credential.CredentialRecordImpl;
import com.webauthn4j.data.AuthenticationData;
import com.webauthn4j.data.AuthenticationParameters;
import com.webauthn4j.data.AuthenticatorTransport;
import com.webauthn4j.data.RegistrationData;
import com.webauthn4j.data.RegistrationParameters;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.COSEKey;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.client.Origin;
import com.webauthn4j.data.client.challenge.Challenge;
import com.webauthn4j.data.client.challenge.DefaultChallenge;
import com.webauthn4j.server.ServerProperty;
import com.webauthn4j.converter.exception.DataConversionException;
import com.webauthn4j.verifier.exception.VerificationException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class PasskeyService {

    private static final long CHALLENGE_TTL_MS = 180_000L;

    private final UserPasskeyMapper passkeyMapper;
    private final CsmProperties properties;
    private final ObjectMapper objectMapper;
    private final WebAuthnManager webAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager();
    private final ObjectConverter objectConverter = new ObjectConverter();
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, StoredChallenge> challengeCache = new ConcurrentHashMap<>();

    public PasskeyService(
            UserPasskeyMapper passkeyMapper,
            CsmProperties properties,
            ObjectMapper objectMapper
    ) {
        this.passkeyMapper = passkeyMapper;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    public List<UserPasskeyEntity> listByUserId(String userId) {
        return passkeyMapper.selectList(
                new LambdaQueryWrapper<UserPasskeyEntity>()
                        .eq(UserPasskeyEntity::getUserId, userId)
                        .orderByDesc(UserPasskeyEntity::getCreatedAt)
        );
    }

    public long countByUserId(String userId) {
        return passkeyMapper.selectCount(
                new LambdaQueryWrapper<UserPasskeyEntity>()
                        .eq(UserPasskeyEntity::getUserId, userId)
        );
    }

    public Map<String, Object> createRegistrationOptions(
            String challengeKey,
            UserEntity user,
            List<UserPasskeyEntity> existingPasskeys
    ) {
        Challenge challenge = generateChallenge();
        challengeCache.put("reg:" + challengeKey, new StoredChallenge(challenge, System.currentTimeMillis() + CHALLENGE_TTL_MS));

        List<Map<String, Object>> excludeCredentials = new ArrayList<>();
        for (UserPasskeyEntity existing : existingPasskeys) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", b64UrlEncode(existing.getCredentialId()));
            item.put("type", "public-key");
            List<String> transports = parseTransports(existing.getTransportsJson());
            if (!transports.isEmpty()) {
                item.put("transports", transports);
            }
            excludeCredentials.add(item);
        }

        Map<String, Object> rp = Map.of(
                "id", properties.getAuth().getRpId(),
                "name", properties.getAuth().getRpName()
        );
        Map<String, Object> userMap = Map.of(
                "id", b64UrlEncode(user.getId().getBytes(StandardCharsets.UTF_8)),
                "name", user.getUsername(),
                "displayName", user.getUsername()
        );
        List<Map<String, Object>> pubKeyCredParams = List.of(
                Map.of("type", "public-key", "alg", -7),
                Map.of("type", "public-key", "alg", -257)
        );
        Map<String, Object> authenticatorSelection = Map.of(
                "residentKey", "preferred",
                "userVerification", "preferred"
        );

        Map<String, Object> options = new LinkedHashMap<>();
        options.put("rp", rp);
        options.put("user", userMap);
        options.put("challenge", b64UrlEncode(challenge.getValue()));
        options.put("pubKeyCredParams", pubKeyCredParams);
        options.put("timeout", 60000);
        options.put("attestation", "none");
        options.put("excludeCredentials", excludeCredentials);
        options.put("authenticatorSelection", authenticatorSelection);
        return options;
    }

    public UserPasskeyEntity verifyAndSaveRegistration(
            String challengeKey,
            UserEntity user,
            String label,
            String registrationResponseJson,
            String originHeader
    ) {
        Challenge expectedChallenge = consumeChallenge("reg:" + challengeKey);
        Origin expectedOrigin = resolveAndValidateOrigin(originHeader);

        RegistrationData registrationData;
        try {
            registrationData = webAuthnManager.parseRegistrationResponseJSON(registrationResponseJson);
            ServerProperty serverProperty = new ServerProperty(
                    expectedOrigin,
                    properties.getAuth().getRpId(),
                    expectedChallenge
            );
            RegistrationParameters params = new RegistrationParameters(serverProperty, null, false, true);
            webAuthnManager.verify(registrationData, params);
        } catch (DataConversionException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Malformed passkey registration payload");
        } catch (VerificationException e) {
            throw new BizException(ErrorCode.INVALID_2FA, "Passkey registration verification failed: " + e.getMessage());
        }

        CredentialRecord record = new CredentialRecordImpl(
                registrationData.getAttestationObject(),
                registrationData.getCollectedClientData(),
                registrationData.getClientExtensions(),
                registrationData.getTransports()
        );

        AttestedCredentialData attested = record.getAttestedCredentialData();
        byte[] coseBytes = objectConverter.getCborConverter().writeValueAsBytes(attested.getCOSEKey());

        List<String> transportValues = new ArrayList<>();
        if (record.getTransports() != null) {
            for (AuthenticatorTransport transport : record.getTransports()) {
                transportValues.add(transport.getValue());
            }
        }

        long now = System.currentTimeMillis();
        UserPasskeyEntity entity = new UserPasskeyEntity();
        entity.setId(UUID.randomUUID().toString());
        entity.setUserId(user.getId());
        entity.setLabel(label == null || label.isBlank() ? "Passkey" : label.trim());
        entity.setCredentialId(attested.getCredentialId());
        entity.setAaguid(attested.getAaguid() != null ? attested.getAaguid().getBytes() : new byte[16]);
        entity.setCosePublicKey(coseBytes);
        entity.setSignCount(record.getCounter());
        entity.setUvInitialized(Boolean.TRUE.equals(record.isUvInitialized()));
        entity.setBackupEligible(Boolean.TRUE.equals(record.isBackupEligible()));
        entity.setBackupState(Boolean.TRUE.equals(record.isBackedUp()));
        entity.setTransportsJson(serializeTransports(transportValues));
        entity.setLastUsedAt(null);
        entity.setCreatedAt(now);
        passkeyMapper.insert(entity);
        return entity;
    }

    public Map<String, Object> createAssertionOptions(String challengeKey, List<UserPasskeyEntity> passkeys) {
        Challenge challenge = generateChallenge();
        challengeCache.put("auth:" + challengeKey, new StoredChallenge(challenge, System.currentTimeMillis() + CHALLENGE_TTL_MS));

        List<Map<String, Object>> allowCredentials = new ArrayList<>();
        for (UserPasskeyEntity pk : passkeys) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", b64UrlEncode(pk.getCredentialId()));
            item.put("type", "public-key");
            List<String> transports = parseTransports(pk.getTransportsJson());
            if (!transports.isEmpty()) {
                item.put("transports", transports);
            }
            allowCredentials.add(item);
        }

        Map<String, Object> options = new LinkedHashMap<>();
        options.put("challenge", b64UrlEncode(challenge.getValue()));
        options.put("timeout", 60000);
        options.put("rpId", properties.getAuth().getRpId());
        options.put("allowCredentials", allowCredentials);
        options.put("userVerification", "preferred");
        return options;
    }

    public UserPasskeyEntity verifyAssertion(
            String challengeKey,
            List<UserPasskeyEntity> userPasskeys,
            String authenticationResponseJson,
            String originHeader
    ) {
        Challenge expectedChallenge = consumeChallenge("auth:" + challengeKey);
        Origin expectedOrigin = resolveAndValidateOrigin(originHeader);

        AuthenticationData authData;
        try {
            authData = webAuthnManager.parseAuthenticationResponseJSON(authenticationResponseJson);
        } catch (DataConversionException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Malformed passkey assertion payload");
        }

        byte[] credentialId = authData.getCredentialId();
        UserPasskeyEntity matched = userPasskeys.stream()
                .filter(pk -> java.util.Arrays.equals(pk.getCredentialId(), credentialId))
                .findFirst()
                .orElseThrow(() -> new BizException(ErrorCode.INVALID_2FA, "Unknown passkey credential"));

        try {
            COSEKey coseKey = objectConverter.getCborConverter().readValue(matched.getCosePublicKey(), COSEKey.class);
            AAGUID aaguid = matched.getAaguid() != null && matched.getAaguid().length == 16
                    ? new AAGUID(matched.getAaguid())
                    : AAGUID.ZERO;
            AttestedCredentialData attestedCredentialData = new AttestedCredentialData(
                    aaguid,
                    matched.getCredentialId(),
                    coseKey
            );

            Set<AuthenticatorTransport> transports = new HashSet<>();
            for (String t : parseTransports(matched.getTransportsJson())) {
                transports.add(AuthenticatorTransport.create(t));
            }

            CredentialRecord storedRecord = new CredentialRecordImpl(
                    new NoneAttestationStatement(),
                    Boolean.TRUE.equals(matched.getUvInitialized()),
                    Boolean.TRUE.equals(matched.getBackupEligible()),
                    Boolean.TRUE.equals(matched.getBackupState()),
                    matched.getSignCount() != null ? matched.getSignCount() : 0L,
                    attestedCredentialData,
                    null,
                    null,
                    null,
                    transports
            );

            ServerProperty serverProperty = new ServerProperty(
                    expectedOrigin,
                    properties.getAuth().getRpId(),
                    expectedChallenge
            );
            AuthenticationParameters parameters = new AuthenticationParameters(
                    serverProperty,
                    storedRecord,
                    List.of(matched.getCredentialId()),
                    false,
                    true
            );
            webAuthnManager.verify(authData, parameters);
        } catch (VerificationException e) {
            throw new BizException(ErrorCode.INVALID_2FA, "Passkey verification failed: " + e.getMessage());
        }

        long newCount = authData.getAuthenticatorData().getSignCount();
        long now = System.currentTimeMillis();
        UserPasskeyEntity update = new UserPasskeyEntity();
        update.setId(matched.getId());
        update.setSignCount(newCount);
        update.setLastUsedAt(now);
        passkeyMapper.updateById(update);

        matched.setSignCount(newCount);
        matched.setLastUsedAt(now);
        return matched;
    }

    public UserPasskeyEntity renamePasskey(String userId, String passkeyId, String newLabel) {
        UserPasskeyEntity existing = passkeyMapper.selectOne(
                new LambdaQueryWrapper<UserPasskeyEntity>()
                        .eq(UserPasskeyEntity::getId, passkeyId)
                        .eq(UserPasskeyEntity::getUserId, userId)
        );
        if (existing == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Passkey not found");
        }
        String trimmed = newLabel.trim();
        UserPasskeyEntity update = new UserPasskeyEntity();
        update.setId(existing.getId());
        update.setLabel(trimmed);
        passkeyMapper.updateById(update);
        existing.setLabel(trimmed);
        return existing;
    }

    public UserPasskeyEntity deletePasskey(UserEntity user, String passkeyId) {
        UserPasskeyEntity existing = passkeyMapper.selectOne(
                new LambdaQueryWrapper<UserPasskeyEntity>()
                        .eq(UserPasskeyEntity::getId, passkeyId)
                        .eq(UserPasskeyEntity::getUserId, user.getId())
        );
        if (existing == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "Passkey not found");
        }
        long passkeyCount = countByUserId(user.getId());
        if (!Boolean.TRUE.equals(user.getTotpEnabled()) && passkeyCount <= 1) {
            throw new BizException(ErrorCode.LAST_2FA_FACTOR, "Cannot delete the last remaining 2FA method");
        }
        passkeyMapper.deleteById(existing.getId());
        return existing;
    }

    @Scheduled(fixedDelay = 60000)
    public void cleanupExpiredChallenges() {
        long now = System.currentTimeMillis();
        challengeCache.entrySet().removeIf(entry -> entry.getValue().expiresAt() < now);
    }

    private Challenge generateChallenge() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return new DefaultChallenge(bytes);
    }

    private Challenge consumeChallenge(String key) {
        StoredChallenge stored = challengeCache.remove(key);
        if (stored == null || stored.expiresAt() < System.currentTimeMillis()) {
            throw new BizException(ErrorCode.PRE_AUTH_EXPIRED, "WebAuthn challenge expired, please retry");
        }
        return stored.challenge();
    }

    private Origin resolveAndValidateOrigin(String originHeader) {
        List<String> allowed = properties.getAuth().getAllowedOrigins();
        if (originHeader == null || originHeader.isBlank()) {
            if (allowed != null && !allowed.isEmpty()) {
                return Origin.create(allowed.get(0));
            }
            throw new BizException(ErrorCode.BAD_REQUEST, "Origin header is required");
        }
        String normalized = originHeader.trim();
        if (allowed != null && !allowed.isEmpty() && !allowed.contains(normalized)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Origin not allowed: " + normalized);
        }
        return Origin.create(normalized);
    }

    private String b64UrlEncode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String serializeTransports(List<String> transports) {
        try {
            return objectMapper.writeValueAsString(transports);
        } catch (JsonProcessingException e) {
            return "[]";
        }
    }

    private List<String> parseTransports(String json) {
        if (json == null || json.isBlank()) {
            return Collections.emptyList();
        }
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (JsonProcessingException e) {
            return Collections.emptyList();
        }
    }

    private record StoredChallenge(Challenge challenge, long expiresAt) {
    }
}

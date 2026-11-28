package com.cloudserver.manager.ssh;

import com.cloudserver.manager.common.BizException;
import com.cloudserver.manager.common.ErrorCode;
import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyEncryptionContext;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyPairResourceWriter;
import org.apache.sshd.common.digest.BuiltinDigests;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.common.util.security.SecurityUtils;
import org.apache.sshd.common.util.security.eddsa.EdDSASecurityProviderUtils;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Iterator;

@Component
public class SshKeyParser {

    public ParsedKeyInfo parsePrivateKey(String privateKeyPem, String passphrase) {
        if (privateKeyPem == null || privateKeyPem.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "Private key content must not be empty");
        }
        String normalizedPem = privateKeyPem.replace("\r\n", "\n").trim() + "\n";
        FilePasswordProvider passwordProvider = (passphrase != null && !passphrase.isEmpty())
                ? FilePasswordProvider.of(passphrase)
                : FilePasswordProvider.EMPTY;

        try (ByteArrayInputStream in = new ByteArrayInputStream(normalizedPem.getBytes(StandardCharsets.UTF_8))) {
            Iterable<KeyPair> pairs = SecurityUtils.loadKeyPairIdentities(
                    null,
                    NamedResource.ofName("ssh-credential-key"),
                    in,
                    passwordProvider
            );
            Iterator<KeyPair> it = pairs != null ? pairs.iterator() : null;
            if (it == null || !it.hasNext()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Unable to parse SSH private key");
            }
            KeyPair kp = it.next();
            if (kp == null || kp.getPrivate() == null || kp.getPublic() == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, "Parsed SSH key pair is incomplete");
            }
            return extractInfo(kp, null);
        } catch (BizException e) {
            throw e;
        } catch (Exception e) {
            String detail = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            throw new BizException(ErrorCode.BAD_REQUEST, "Invalid SSH private key or passphrase: " + detail);
        }
    }

    public GeneratedKeyPair generateEd25519KeyPair(String comment) {
        String cleanComment = comment != null ? comment.trim() : "";
        try {
            KeyPair kp = KeyUtils.generateKeyPair(KeyPairProvider.SSH_ED25519, EdDSASecurityProviderUtils.KEY_SIZE);

            ByteArrayOutputStream privOut = new ByteArrayOutputStream();
            OpenSSHKeyPairResourceWriter.INSTANCE.writePrivateKey(
                    kp,
                    cleanComment,
                    (OpenSSHKeyEncryptionContext) null,
                    privOut
            );
            String privateKeyPem = privOut.toString(StandardCharsets.UTF_8);

            ParsedKeyInfo info = extractInfo(kp, cleanComment);
            return new GeneratedKeyPair(privateKeyPem, info.publicKey(), info.keyAlgorithm(), info.fingerprint());
        } catch (Exception e) {
            String detail = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            throw new BizException(ErrorCode.INTERNAL_ERROR, "Failed to generate Ed25519 key pair: " + detail);
        }
    }

    private ParsedKeyInfo extractInfo(KeyPair kp, String comment) throws Exception {
        PublicKey pub = kp.getPublic();
        String algorithm = KeyUtils.getKeyType(pub);
        String fingerprint = KeyUtils.getFingerPrint(BuiltinDigests.sha256, pub);

        ByteArrayOutputStream pubOut = new ByteArrayOutputStream();
        OpenSSHKeyPairResourceWriter.INSTANCE.writePublicKey(pub, comment != null ? comment : "", pubOut);
        String publicKeyLine = pubOut.toString(StandardCharsets.UTF_8).trim();

        return new ParsedKeyInfo(kp, publicKeyLine, algorithm, fingerprint);
    }

    public record ParsedKeyInfo(
            KeyPair keyPair,
            String publicKey,
            String keyAlgorithm,
            String fingerprint
    ) {
    }

    public record GeneratedKeyPair(
            String privateKeyPem,
            String publicKey,
            String keyAlgorithm,
            String fingerprint
    ) {
    }
}

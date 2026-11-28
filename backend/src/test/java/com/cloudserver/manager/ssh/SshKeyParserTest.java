package com.cloudserver.manager.ssh;

import com.cloudserver.manager.common.BizException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SshKeyParserTest {

    private final SshKeyParser parser = new SshKeyParser();

    @Test
    void shouldGenerateEd25519KeyPairAndRoundTripParse() {
        SshKeyParser.GeneratedKeyPair generated = parser.generateEd25519KeyPair("ops@csm");

        assertNotNull(generated.privateKeyPem());
        assertTrue(generated.privateKeyPem().contains("BEGIN OPENSSH PRIVATE KEY"));
        assertTrue(generated.publicKey().startsWith("ssh-ed25519 "));
        assertTrue(generated.publicKey().endsWith("ops@csm"));
        assertEquals("ssh-ed25519", generated.keyAlgorithm());
        assertNotNull(generated.fingerprint());
        assertTrue(generated.fingerprint().startsWith("SHA256:"));

        SshKeyParser.ParsedKeyInfo parsed = parser.parsePrivateKey(generated.privateKeyPem(), null);
        assertEquals("ssh-ed25519", parsed.keyAlgorithm());
        assertEquals(generated.fingerprint(), parsed.fingerprint());
        assertNotNull(parsed.keyPair().getPrivate());
        assertNotNull(parsed.keyPair().getPublic());
    }

    @Test
    void shouldRejectInvalidPrivateKey() {
        assertThrows(BizException.class, () -> parser.parsePrivateKey("not-a-valid-pem", null));
        assertThrows(BizException.class, () -> parser.parsePrivateKey("   ", null));
    }
}

package name.ulbricht.crypto.cipher;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;

import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Compares with published test vectors.
class TextCipherTest {

    @Test
    void aesInEcbModeFollowsFips197() throws Exception {
        final var method = new CipherMethod("AES", "ECB", "PKCS5Padding", List.of(16), 0, 0);
        final var key = new SecretKeySpec(bytes("000102030405060708090a0b0c0d0e0f"), "AES");
        final var encrypted = new TextCipher(method, key, new byte[0], 1, new byte[0])
                .encrypt(bytes("00112233445566778899aabbccddeeff"));
        // the second block is padding
        assertTrue(HexFormat.of().formatHex(encrypted).startsWith("69c4e0d86a7b0430d8cdb78070b4c55a"));
        assertEquals(32, encrypted.length);
    }

    @Test
    void chaCha20FollowsRfc8439() throws Exception {
        final var method = new CipherMethod("ChaCha20", "", "", List.of(32), 12, 0);
        final var key = new SecretKeySpec(
                bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), "ChaCha20");
        final var cipher = new TextCipher(method, key, new byte[0], 1, bytes("000000000000004a00000000"));
        final var text = "Ladies and Gentlemen of the class of '99".getBytes(StandardCharsets.US_ASCII);
        final var encrypted = cipher.encrypt(text);
        assertTrue(HexFormat.of().formatHex(encrypted).startsWith("6e2e359a2568f98041ba0728dd0d6981"));
        assertArrayEquals(text, cipher.decrypt(encrypted));
    }

    @Test
    void keyDerivationFollowsRfc6070() throws Exception {
        final var method = new CipherMethod("AES", "GCM", "NoPadding", List.of(16), 12, 0);
        final var key = KeyDerivation.derive(method, 16, "PBKDF2WithHmacSHA1", "password",
                "salt".getBytes(StandardCharsets.US_ASCII), 4096);
        assertEquals("4b007901b765489abead49d926f721d0", HexFormat.of().formatHex(key.getEncoded()));
        assertTrue(KeyDerivation.algorithms().contains("PBKDF2WithHmacSHA256"));
    }

    private static byte[] bytes(final String hex) {
        return HexFormat.of().parseHex(hex);
    }
}

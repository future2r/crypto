package name.ulbricht.crypto.pipeline;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;
import java.util.zip.DataFormatException;

import org.junit.jupiter.api.Test;

import name.ulbricht.crypto.cipher.CipherCatalog;
import name.ulbricht.crypto.cipher.CipherMethod;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PipelineTest {

    private static final String TEXT = "Größe 😀 – Fischers Fritz fischt frische Fische, frische Fische fischt Fritz.";

    private static final CipherMethod GCM = new CipherMethod("AES", "GCM", "NoPadding", List.of(32), 12, 0);
    private static final CipherMethod CTR = new CipherMethod("AES", "CTR", "NoPadding", List.of(32), 16, 0);

    private final Pipeline pipeline = new Pipeline();

    @Test
    void everyMethodGivesTheTextBack() throws Exception {
        for (final var method : CipherCatalog.discover()) {
            for (final var text : List.of("", "a", TEXT)) {
                for (final var level : List.of(0, 9)) {
                    final var result = this.pipeline.run(request(text, level, method, "secret"));
                    assertEquals(Outcome.ORIGINAL, result.outcome(), method.transformation());
                    assertEquals(text, result.decryptedText(), method.transformation());
                }
            }
        }
    }

    @Test
    void compressionMakesRepetitionsShorter() throws Exception {
        final var compressed = this.pipeline.run(request(TEXT.repeat(10), 6, GCM, "secret"));
        final var plain = this.pipeline.run(request(TEXT.repeat(10), 0, GCM, "secret"));
        assertTrue(compressed.encrypted().length * 4 < plain.encrypted().length);
        assertSame(plain.plain(), plain.compressed());
        // the tag of GCM
        assertEquals(plain.plain().length + 16, plain.encrypted().length);
    }

    @Test
    void anAuthenticatedMethodDetectsAWrongPassword() throws Exception {
        final var result = this.pipeline.run(request(TEXT, 0, GCM, "wrong"));
        assertEquals(Outcome.REJECTED, result.outcome());
        assertEquals("", result.decryptedText());
    }

    @Test
    void anUnauthenticatedMethodDoesNotDetectAWrongPassword() throws Exception {
        final var wrong = this.pipeline.run(request(TEXT, 0, CTR, "wrong"));
        assertEquals(Outcome.WRONG_TEXT, wrong.outcome());
        assertNotEquals(TEXT, wrong.decryptedText());
        assertEquals(Outcome.NOT_DECOMPRESSIBLE, this.pipeline.run(request(TEXT, 6, CTR, "wrong")).outcome());
    }

    @Test
    void aKeySizeThatTheMethodDoesNotHaveIsAnError() {
        final var method = new CipherMethod("AES", "GCM", "NoPadding", List.of(5), 12, 0);
        final var request = request(TEXT, 0, method, "secret");
        assertThrows(GeneralSecurityException.class, () -> this.pipeline.run(request));
    }

    @Test
    void theKeyIsMadeOnlyOnce() throws Exception {
        final var first = this.pipeline.run(request(TEXT, 0, GCM, "secret"));
        final var second = this.pipeline.run(request("other", 0, GCM, "secret"));
        assertSame(first.keyTime(), second.keyTime());
    }

    @Test
    void incompleteDataCannotBeDecompressed() throws Exception {
        final var data = Deflate.compress(new byte[100_000], 9);
        assertArrayEquals(new byte[100_000], Deflate.decompress(data));
        assertThrows(DataFormatException.class, () -> Deflate.decompress(Arrays.copyOf(data, 20)));
        assertThrows(DataFormatException.class, () -> Deflate.decompress(new byte[0]));
    }

    private static Request request(final String text, final int level, final CipherMethod method,
            final String decryptionPassword) {
        final var keySize = method.keySizes().isEmpty() ? 0 : method.keySizes().getLast();
        final var salt = new byte[method.isPasswordBased() ? method.saltLength() : 16];
        return new Request(text, level, method, keySize, "PBKDF2WithHmacSHA256", 10, salt,
                new byte[method.ivLength()], "secret", decryptionPassword);
    }
}

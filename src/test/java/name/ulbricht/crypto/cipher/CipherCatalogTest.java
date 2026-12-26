package name.ulbricht.crypto.cipher;

import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CipherCatalogTest {

    private static final List<CipherMethod> METHODS = CipherCatalog.discover();

    @Test
    void findsTheMethodsEveryJavaRuntimeHas() {
        assertEquals(new CipherMethod("AES", "GCM", "NoPadding", List.of(16, 24, 32), 12, 0),
                find("AES/GCM/NoPadding"));
        assertEquals(new CipherMethod("AES", "CBC", "PKCS5Padding", List.of(16, 24, 32), 16, 0),
                find("AES/CBC/PKCS5Padding"));
        assertEquals(new CipherMethod("ChaCha20-Poly1305", "", "", List.of(32), 12, 0), find("ChaCha20-Poly1305"));
        assertEquals(new CipherMethod("DES", "ECB", "PKCS5Padding", List.of(8), 0, 0), find("DES/ECB/PKCS5Padding"));
    }

    @Test
    void findsWhatPasswordBasedMethodsNeed() {
        assertEquals(new CipherMethod("PBEWithHmacSHA256AndAES_256", "", "", List.of(), 16, 16),
                find("PBEWithHmacSHA256AndAES_256"));
        assertEquals(new CipherMethod("PBEWithMD5AndDES", "", "", List.of(), 0, 8), find("PBEWithMD5AndDES"));
        // the slash belongs to the name
        assertEquals("PBEWithHmacSHA512/256AndAES_128", find("PBEWithHmacSHA512/256AndAES_128").algorithm());
    }

    @Test
    void leavesOutWhatCannotEncryptAnyTextWithAPassword() {
        final var algorithms = METHODS.stream().map(CipherMethod::algorithm).collect(Collectors.toSet());
        assertFalse(algorithms.contains("RSA"));
        assertFalse(algorithms.contains("HPKE"));
        assertFalse(algorithms.contains("AES_128"));
        assertFalse(algorithms.contains("DESedeWrap"));
        for (final var name : List.of("AES/CBC/NoPadding", "AES/KW/PKCS5Padding", "AES/CFB8/NoPadding")) {
            assertTrue(METHODS.stream().noneMatch(method -> method.transformation().equals(name)), name);
        }
    }

    @Test
    void everyMethodIsListedOnceAndTheBestKnownModeComesFirst() {
        assertEquals(METHODS.size(), METHODS.stream().map(CipherMethod::transformation).distinct().count());
        assertEquals("AES/GCM/NoPadding", METHODS.getFirst().transformation());
        assertTrue(METHODS.getLast().isPasswordBased());
    }

    @Test
    void knowsHowSecureAMethodIs() {
        assertEquals(SecurityLevel.AUTHENTICATED, find("AES/GCM/NoPadding").securityLevel());
        assertEquals(SecurityLevel.AUTHENTICATED, find("ChaCha20-Poly1305").securityLevel());
        assertEquals(SecurityLevel.UNAUTHENTICATED, find("AES/CTR/NoPadding").securityLevel());
        assertEquals(SecurityLevel.UNAUTHENTICATED, find("PBEWithHmacSHA256AndAES_256").securityLevel());
        assertEquals(SecurityLevel.PATTERNS, find("AES/ECB/PKCS5Padding").securityLevel());
        assertEquals(SecurityLevel.OUTDATED, find("DESede/CBC/PKCS5Padding").securityLevel());
        assertEquals(SecurityLevel.OUTDATED, find("PBEWithSHA1AndRC4_128").securityLevel());
    }

    @Test
    void parityBitsOfDesDoNotCount() {
        assertEquals(56, find("DES/CBC/PKCS5Padding").keyBits(8));
        assertEquals(168, find("DESede/CBC/PKCS5Padding").keyBits(24));
        assertEquals(256, find("AES/GCM/NoPadding").keyBits(32));
    }

    private static CipherMethod find(final String transformation) {
        return METHODS.stream().filter(method -> method.transformation().equals(transformation)).findFirst()
                .orElseThrow(() -> new AssertionError(transformation));
    }
}

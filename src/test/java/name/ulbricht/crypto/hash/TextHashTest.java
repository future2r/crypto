package name.ulbricht.crypto.hash;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TextHashTest {

    @Test
    void hashesFollowTheStandards() {
        assertEquals("900150983cd24fb0d6963f7d28e17f72", hash("MD5"));
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hash("SHA-256"));
        assertEquals("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", hash("SHA3-256"));
    }

    @Test
    void everyAlgorithmWorksAndTheOutdatedOnesAreTheLast() {
        final var algorithms = TextHash.algorithms();
        assertTrue(algorithms.contains("SHA-256"));
        algorithms.forEach(algorithm -> assertTrue(TextHash.hash(algorithm, new byte[0]).length > 0, algorithm));
        assertFalse(TextHash.isOutdated(algorithms.getFirst()));
        assertTrue(TextHash.isOutdated(algorithms.getLast()));
    }

    @Test
    void anUnknownAlgorithmIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> TextHash.hash("CRC-0", new byte[0]));
    }

    private static String hash(final String algorithm) {
        return HexFormat.of().formatHex(TextHash.hash(algorithm, "abc".getBytes(StandardCharsets.US_ASCII)));
    }
}

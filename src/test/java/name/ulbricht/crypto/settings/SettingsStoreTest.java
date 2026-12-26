package name.ulbricht.crypto.settings;

import java.util.Arrays;
import java.util.Optional;
import java.util.prefs.Preferences;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SettingsStoreTest {

    private static final String NODE = "name/ulbricht/crypto";

    @BeforeEach
    void clearPreferences() {
        InMemoryPreferencesFactory.reset();
    }

    @Test
    void withoutStoredValuesTheDefaultsApply() {
        assertEquals(Settings.DEFAULTS, new SettingsStore().load());
    }

    @Test
    void storedValuesAreLoadedAgain() {
        final var settings = new Settings(Optional.of(new WindowState(1, 2, 900, 800, true)), false, 9,
                "DES/CBC/PKCS5Padding", 8, "PBKDF2WithHmacSHA1", 1000, false, DataFormat.BASE64, "MD5", true);
        new SettingsStore().save(settings);
        assertEquals(settings, new SettingsStore().load());
    }

    @Test
    void damagedValuesAreReplaced() {
        final var node = Preferences.userRoot().node(NODE);
        node.put("format", "ROT13");
        node.putInt("compressionLevel", 99);
        node.node("window").putDouble("x", 5);
        final var settings = new SettingsStore().load();
        assertEquals(DataFormat.HEX, settings.format());
        assertEquals(9, settings.compressionLevel());
        assertEquals(Optional.empty(), settings.window());
    }

    @Test
    void noPasswordAndNoTextIsStored() throws Exception {
        new SettingsStore().save(Settings.DEFAULTS);
        final var keys = Preferences.userRoot().node(NODE).keys();
        Arrays.sort(keys);
        assertArrayEquals(new String[] {"compress", "compressionLevel", "details", "format", "freshIv", "hash",
            "iterations", "keyDerivation", "keySize", "transformation"}, keys);
    }

    @Test
    void dataIsShownInBothFormats() {
        final var data = new byte[] {0, 15, -1};
        assertEquals("00 0f ff", DataFormat.HEX.format(data));
        assertEquals("AA//", DataFormat.BASE64.format(data));
    }
}

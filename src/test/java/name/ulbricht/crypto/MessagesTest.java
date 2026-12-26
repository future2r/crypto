package name.ulbricht.crypto;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.Arrays;
import java.util.Locale;
import java.util.Properties;
import java.util.ResourceBundle;
import java.util.Set;

import org.junit.jupiter.api.Test;

import name.ulbricht.crypto.cipher.SecurityLevel;
import name.ulbricht.crypto.pipeline.Outcome;
import name.ulbricht.crypto.settings.DataFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MessagesTest {

    private static final String BUNDLE = "name.ulbricht.crypto.i18n.messages";

    @Test
    void everySecurityLevelAndOutcomeHasAText() {
        Arrays.stream(SecurityLevel.values()).forEach(level -> {
            assertDefined("security." + level.name());
            assertDefined("security.short." + level.name());
        });
        Arrays.stream(DataFormat.values()).forEach(format -> assertDefined("format." + format.name()));
        Arrays.stream(Outcome.values()).forEach(outcome -> assertDefined("outcome." + outcome.name()));
    }

    @Test
    void germanTextsAreComplete() {
        final var english = ResourceBundle.getBundle(BUNDLE, Locale.ROOT);
        final var german = ResourceBundle.getBundle(BUNDLE, Locale.GERMAN);

        assertEquals(Locale.GERMAN, german.getLocale());
        // a bundle includes the keys of its parent: compare the files
        assertEquals(keysOf("messages.properties"), keysOf("messages_de.properties"));
        for (final var key : english.keySet()) {
            assertEquals(new MessageFormat(english.getString(key)).getFormatsByArgumentIndex().length,
                    new MessageFormat(german.getString(key)).getFormatsByArgumentIndex().length, key);
        }
    }

    private static Set<Object> keysOf(final String file) {
        final var properties = new Properties();
        try (var input = Messages.class.getResourceAsStream("i18n/" + file)) {
            properties.load(new InputStreamReader(input, StandardCharsets.UTF_8));
        } catch (final IOException e) {
            throw new UncheckedIOException(e);
        }
        return properties.keySet();
    }

    private static void assertDefined(final String key) {
        assertTrue(Messages.getBundle().containsKey(key), key);
    }
}

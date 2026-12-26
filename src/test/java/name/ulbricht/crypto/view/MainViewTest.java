package name.ulbricht.crypto.view;

import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import javax.imageio.ImageIO;

import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Hyperlink;
import javafx.scene.control.Label;
import javafx.scene.control.TabPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TitledPane;
import javafx.scene.image.WritableImage;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import name.ulbricht.crypto.settings.DataFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Operates the content of the main window. JavaFX runs on its headless platform (`test.jvm.options` in the
/// POM), so the tests need no display and open no window.
class MainViewTest {

    private static final int WIDTH = 920;
    private static final int HEIGHT = 650;

    private static Locale defaultLocale;

    @BeforeAll
    static void startToolkit() throws Exception {
        defaultLocale = Locale.getDefault();
        Locale.setDefault(Locale.US);
        final var started = new CompletableFuture<Void>();
        Platform.setImplicitExit(false);
        Platform.startup(() -> started.complete(null));
        started.get(30, TimeUnit.SECONDS);
    }

    @AfterAll
    static void restoreLocale() {
        Locale.setDefault(defaultLocale);
    }

    @Test
    void typedTextIsEncryptedAndDecrypted() throws Exception {
        final var window = Window.open();
        window.change(() -> window.<TextArea>control("textArea").setText("Hello"));
        assertEquals("5 bytes", window.<Label>control("plainSizeLabel").getText());
        // 13 bytes compressed and 16 bytes for the tag
        assertEquals("29 bytes, 580%", window.<Label>control("encryptedSizeLabel").getText());
        assertEquals("Hello", window.<TextArea>control("decryptedArea").getText());
        assertEquals("The original text", window.<Label>control("outcomeLabel").getText());

        window.change(() -> window.<CheckBox>control("compressBox").setSelected(false));
        assertEquals("skipped", window.<Label>control("compressedSizeLabel").getText());
        assertEquals("", window.<TextArea>control("compressedArea").getText());
        assertEquals("21 bytes, 420%", window.<Label>control("encryptedSizeLabel").getText());
    }

    @Test
    void theCompressedDataIsShownCompletely() throws Exception {
        final var window = Window.open();
        final var text = "The quick brown fox jumps over the lazy dog. 0123456789 ".repeat(3);
        window.change(() -> window.<TextArea>control("textArea").setText(text));
        final var compressed = window.viewModel().resultProperty().get().compressed();
        assertTrue(compressed.length > 64);
        assertEquals(DataFormat.HEX.format(compressed), window.<TextArea>control("compressedArea").getText());
        window.change(() -> window.<ComboBox<DataFormat>>control("formatBox").setValue(DataFormat.BASE64));
        assertEquals(DataFormat.BASE64.format(compressed), window.<TextArea>control("compressedArea").getText());

        // nothing to compare the size with
        window.change(() -> window.<TextArea>control("textArea").clear());
        assertEquals("0 bytes", window.<Label>control("plainSizeLabel").getText());
        assertEquals("8 bytes", window.<Label>control("compressedSizeLabel").getText());
    }

    @Test
    void boxesOfferWhatTheAlgorithmHas() throws Exception {
        final var window = Window.open();
        window.change(() -> window.<ComboBox<String>>control("algorithmBox").setValue("ChaCha20-Poly1305"));
        assertTrue(window.<ComboBox<String>>control("modeBox").isDisabled());
        assertEquals("", window.<ComboBox<String>>control("modeBox").getValue());

        window.change(() -> window.<ComboBox<String>>control("algorithmBox").setValue("AES"));
        window.change(() -> window.<ComboBox<String>>control("modeBox").setValue("CTR"));
        assertEquals("NoPadding", window.<ComboBox<String>>control("paddingBox").getValue());
        assertEquals("AES/CTR/NoPadding", window.viewModel().methodProperty().get().transformation());

        window.change(() -> window.<ComboBox<String>>control("algorithmBox").setValue("PBEWithMD5AndDES"));
        assertTrue(window.<ComboBox<String>>control("keyDerivationBox").isDisabled());
        assertTrue(window.<Label>control("securityLabel").getText().startsWith("Insecure"));
        assertEquals("The original text", window.<Label>control("outcomeLabel").getText());
    }

    @Test
    void theKeySizeIsShownInBitsOfTheAlgorithm() throws Exception {
        final var window = Window.open();
        onFxThread(window::render);
        window.change(() -> window.<ComboBox<String>>control("algorithmBox").setValue("DES"));
        assertEquals("56 bits", window.<ComboBox<Integer>>control("keySizeBox").getButtonCell().getText());

        window.change(() -> window.<ComboBox<String>>control("algorithmBox").setValue("AES"));
        assertEquals("256 bits", window.<ComboBox<Integer>>control("keySizeBox").getButtonCell().getText());
        window.change(() -> window.<ComboBox<Integer>>control("keySizeBox").setValue(24));
        assertEquals("192 bits", window.<ComboBox<Integer>>control("keySizeBox").getButtonCell().getText());
        // the same 24 bytes, but with parity bits
        window.change(() -> window.<ComboBox<String>>control("algorithmBox").setValue("DESede"));
        assertEquals("168 bits", window.<ComboBox<Integer>>control("keySizeBox").getButtonCell().getText());
    }

    @Test
    void theSummaryStandsForTheHiddenDetails() throws Exception {
        final var window = Window.open();
        final var summary = window.<Label>control("summaryLabel");
        assertTrue(summary.isVisible());
        assertEquals("GCM, 256 bits, PBKDF2WithHmacSHA256, 100,000 iterations, compression level 6",
                summary.getText());
        window.change(() -> {
            window.<CheckBox>control("compressBox").setSelected(false);
            window.<ComboBox<String>>control("algorithmBox").setValue("PBEWithMD5AndDES");
        });
        assertEquals("100,000 iterations", summary.getText());

        window.change(() -> window.<TitledPane>control("detailsPane").setExpanded(true));
        assertFalse(summary.isVisible());
        assertTrue(window.viewModel().getSettings(Optional.empty()).details());
    }

    @Test
    void anotherPasswordIsAskedForOnlyIfWanted() throws Exception {
        final var window = Window.open();
        final var field = window.<TextField>control("decryptionPasswordField");
        assertFalse(field.isVisible());
        window.change(() -> window.<Hyperlink>control("passwordLink").fire());
        assertTrue(field.isVisible());
        window.change(() -> field.setText("wrong"));
        assertEquals("Decryption refused: wrong password", window.<Label>control("outcomeLabel").getText());

        window.change(() -> window.<Hyperlink>control("passwordLink").fire());
        assertFalse(field.isVisible());
        assertEquals("The original text", window.<Label>control("outcomeLabel").getText());
    }

    @Test
    void theAboutDialogBringsItsStylesheet() throws Exception {
        assertEquals(List.of(MainView.getStylesheet()),
                onFxThread(() -> List.copyOf(new AboutPane(AboutInfo.ofRuntime()).getStylesheets())));
    }

    @Test
    void aWrongOrMissingPasswordIsReported() throws Exception {
        final var window = Window.open();
        window.change(() -> {
            window.<Hyperlink>control("passwordLink").fire();
            window.<TextField>control("decryptionPasswordField").setText("wrong");
        });
        assertEquals("Decryption refused: wrong password", window.<Label>control("outcomeLabel").getText());
        assertEquals("", window.<TextArea>control("decryptedArea").getText());

        window.change(() -> window.<TextField>control("passwordField").clear());
        assertEquals("Enter a password", window.<Label>control("outcomeLabel").getText());
        assertEquals("", window.<TextArea>control("encryptedArea").getText());
    }

    @Test
    void theFormatAppliesToCiphertextAndHash() throws Exception {
        final var window = Window.open();
        window.change(() -> window.<TextArea>control("textArea").setText("abc"));
        assertTrue(window.<TextArea>control("hashArea").getText().startsWith("ba 78 16 bf"));
        window.change(() -> window.<ComboBox<DataFormat>>control("formatBox").setValue(DataFormat.BASE64));
        assertTrue(window.<TextArea>control("hashArea").getText().startsWith("ungWv48Bz+pB"));
        assertFalse(window.<TextArea>control("encryptedArea").getText().contains(" "));
        window.change(() -> window.<ComboBox<String>>control("hashBox").setValue("MD5"));
        assertTrue(window.<Label>control("hashHintLabel").getText().startsWith("Broken"));
    }

    /// Renders the window in English, also for the picture in `README.md`:
    /// `mvnw test -Dtest=MainViewTest -Dscreenshot=docs/screenshot.png`.
    @Test
    @EnabledIfSystemProperty(named = "screenshot", matches = ".+")
    void renderScreenshot() throws Exception {
        final var window = Window.open();
        write(onFxThread(window::render), Path.of(System.getProperty("screenshot")));
    }

    /// Renders the window in German, with the details, an outdated algorithm and a wrong password:
    /// `mvnw test -Dtest=MainViewTest -Dscreenshot.german=target/german.png`.
    @Test
    @EnabledIfSystemProperty(named = "screenshot.german", matches = ".+")
    void renderGermanScreenshot() throws Exception {
        Locale.setDefault(Locale.GERMANY);
        try {
            final var window = Window.open();
            window.change(() -> {
                window.<TitledPane>control("detailsPane").setExpanded(true);
                window.<ComboBox<String>>control("algorithmBox").setValue("DESede");
                window.<CheckBox>control("compressBox").setSelected(false);
                window.<Hyperlink>control("passwordLink").fire();
            });
            window.change(() -> window.<ComboBox<String>>control("modeBox").setValue("CTR"));
            window.change(() -> window.<TextField>control("decryptionPasswordField").setText("falsch"));
            write(onFxThread(window::render), Path.of(System.getProperty("screenshot.german")));
        } finally {
            Locale.setDefault(Locale.US);
        }
    }

    /// Renders the tab of the hash: `mvnw test -Dtest=MainViewTest -Dscreenshot.hash=target/hash.png`.
    @Test
    @EnabledIfSystemProperty(named = "screenshot.hash", matches = ".+")
    void renderHashScreenshot() throws Exception {
        final var window = Window.open();
        window.change(() -> window.<TabPane>control("tabPane").getSelectionModel().selectLast());
        write(onFxThread(window::render), Path.of(System.getProperty("screenshot.hash")));
    }

    /// Renders the About dialog in English: `mvnw test -Dtest=MainViewTest -Dscreenshot.about=target/about.png`.
    @Test
    @EnabledIfSystemProperty(named = "screenshot.about", matches = ".+")
    void renderAboutScreenshot() throws Exception {
        final var image = onFxThread(() -> {
            final var scene = new Scene(new AboutPane(AboutInfo.ofRuntime()));
            return scene.snapshot(null);
        });
        write(image, Path.of(System.getProperty("screenshot.about")));
    }

    private static <T> T onFxThread(final Callable<T> action) throws Exception {
        final var result = new CompletableFuture<T>();
        Platform.runLater(() -> {
            try {
                result.complete(action.call());
            } catch (final Throwable t) {
                result.completeExceptionally(t);
            }
        });
        return result.get(60, TimeUnit.SECONDS);
    }

    private static void write(final WritableImage image, final Path file) throws Exception {
        final var width = (int) image.getWidth();
        final var height = (int) image.getHeight();
        final var copy = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        for (var y = 0; y < height; y++) {
            for (var x = 0; x < width; x++) {
                copy.setRGB(x, y, image.getPixelReader().getArgb(x, y));
            }
        }
        final var target = file.toAbsolutePath();
        Files.createDirectories(target.getParent());
        ImageIO.write(copy, "png", target.toFile());
    }

    /// The content of a main window with its real, asynchronous view model.
    private record Window(FXMLLoader loader, Scene scene) {

        static Window open() throws Exception {
            final var window = onFxThread(() -> {
                final var loader = MainView.load();
                return new Window(loader, new Scene(loader.<Parent>getRoot(), WIDTH, HEIGHT));
            });
            window.change(() -> { });
            return window;
        }

        MainViewModel viewModel() {
            return this.loader.<MainViewController>getController().getViewModel();
        }

        /// Changes inputs and waits for the result.
        void change(final Runnable action) throws Exception {
            onFxThread(() -> {
                action.run();
                return null;
            });
            final var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            while (onFxThread(() -> viewModel().busyProperty().get())) {
                assertTrue(System.nanoTime() < deadline, "no result in time");
                Thread.sleep(5);
            }
        }

        @SuppressWarnings("unchecked")
        <T> T control(final String id) {
            return (T) this.loader.getNamespace().get(id);
        }

        WritableImage render() {
            this.scene.getRoot().applyCss();
            this.scene.getRoot().layout();
            return this.scene.snapshot(null);
        }
    }
}

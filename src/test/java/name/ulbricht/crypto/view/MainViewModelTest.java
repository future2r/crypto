package name.ulbricht.crypto.view;

import java.util.ArrayDeque;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;

import org.junit.jupiter.api.Test;

import name.ulbricht.crypto.Messages;
import name.ulbricht.crypto.cipher.CipherCatalog;
import name.ulbricht.crypto.cipher.CipherMethod;
import name.ulbricht.crypto.cipher.KeyDerivation;
import name.ulbricht.crypto.hash.TextHash;
import name.ulbricht.crypto.pipeline.Outcome;
import name.ulbricht.crypto.settings.DataFormat;
import name.ulbricht.crypto.settings.Settings;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MainViewModelTest {

    private static final List<CipherMethod> METHODS = CipherCatalog.discover();

    /// Settings that differ from the defaults in everything but the window.
    private static final Settings OTHER_SETTINGS = new Settings(Optional.empty(), false, 3, "Blowfish/CTR/NoPadding",
            56, "PBKDF2WithHmacSHA512", 1000, false, DataFormat.BASE64, "SHA3-256", true);

    private final MainViewModel viewModel = createViewModel(METHODS, Runnable::run, Runnable::run);

    @Test
    void theSampleIsEncryptedFromTheStart() {
        assertEquals(Outcome.ORIGINAL, this.viewModel.resultProperty().get().outcome());
        assertEquals("AES/GCM/NoPadding", this.viewModel.methodProperty().get().transformation());
        assertEquals("", this.viewModel.errorProperty().get());
        assertFalse(this.viewModel.busyProperty().get());
    }

    @Test
    void typingChangesTheResultAndTheHash() {
        this.viewModel.textProperty().set("abc");
        assertEquals("abc", this.viewModel.resultProperty().get().decryptedText());
        assertTrue(this.viewModel.hashValueProperty().get().startsWith("ba 78 16 bf"));
    }

    @Test
    void theHashFollowsItsAlgorithmAndTheFormat() {
        this.viewModel.textProperty().set("abc");
        this.viewModel.hashProperty().set("MD5");
        assertTrue(this.viewModel.hashValueProperty().get().startsWith("90 01 50 98"));
        this.viewModel.formatProperty().set(DataFormat.BASE64);
        assertEquals("kAFQmDzST7DWlj99KOF/cg==", this.viewModel.hashValueProperty().get());
    }

    @Test
    void anAlgorithmWithoutModesOffersOnlyTheEmptyOne() {
        this.viewModel.algorithmProperty().set("ChaCha20-Poly1305");
        assertEquals(List.of(""), this.viewModel.getModes());
        assertEquals(List.of(32), this.viewModel.getKeySizes());
    }

    @Test
    void choicesThatTheAlgorithmDoesNotHaveAreReplaced() {
        this.viewModel.algorithmProperty().set("DES");
        assertEquals("CBC", this.viewModel.modeProperty().get());
        assertEquals(8, this.viewModel.keySizeProperty().get());
    }

    @Test
    void theModeIsKeptIfTheNextAlgorithmHasItToo() {
        this.viewModel.algorithmProperty().set("DES");
        this.viewModel.modeProperty().set("CTR");
        assertEquals("NoPadding", this.viewModel.paddingProperty().get());
        this.viewModel.algorithmProperty().set("AES");
        assertEquals("CTR", this.viewModel.modeProperty().get());
        assertEquals(Outcome.ORIGINAL, this.viewModel.resultProperty().get().outcome());
    }

    @Test
    void aPasswordBasedAlgorithmHasNoKeySizeAndItsOwnSaltLength() {
        this.viewModel.algorithmProperty().set("PBEWithMD5AndDES");
        assertNull(this.viewModel.keySizeProperty().get());
        assertEquals(8, this.viewModel.resultProperty().get().request().salt().length);
    }

    @Test
    void everyAlgorithmCanBeChosen() {
        this.viewModel.iterationsProperty().set(1);
        for (final var algorithm : this.viewModel.getAlgorithms()) {
            this.viewModel.algorithmProperty().set(algorithm);
            final var result = this.viewModel.resultProperty().get();
            assertEquals(algorithm, result.request().method().algorithm());
            assertEquals(Outcome.ORIGINAL, result.outcome(), algorithm);
        }
    }

    @Test
    void theIvIsNewOnlyIfWanted() {
        final var first = this.viewModel.resultProperty().get().request().iv();
        this.viewModel.textProperty().set("a");
        final var second = this.viewModel.resultProperty().get().request().iv();
        assertNotEquals(DataFormat.HEX.format(first), DataFormat.HEX.format(second));

        this.viewModel.freshIvProperty().set(false);
        this.viewModel.textProperty().set("b");
        assertArrayEquals(second, this.viewModel.resultProperty().get().request().iv());
    }

    @Test
    void anotherPasswordForTheDecryptionIsUsedOnlyIfWanted() {
        this.viewModel.decryptionPasswordProperty().set("wrong");
        assertEquals(Outcome.ORIGINAL, this.viewModel.resultProperty().get().outcome());
        this.viewModel.samePasswordProperty().set(false);
        assertEquals(Outcome.REJECTED, this.viewModel.resultProperty().get().outcome());
    }

    @Test
    void aMissingPasswordIsReportedUntilThereIsOne() {
        this.viewModel.passwordProperty().set("");
        assertEquals(Messages.format("error.passwordMissing"), this.viewModel.errorProperty().get());
        assertFalse(this.viewModel.busyProperty().get());
        this.viewModel.passwordProperty().set("ü");
        assertEquals("", this.viewModel.errorProperty().get());
        assertEquals(Outcome.ORIGINAL, this.viewModel.resultProperty().get().outcome());
    }

    @Test
    void anErrorOfTheEncryptionIsReported() {
        final var broken = new CipherMethod("AES", "GCM", "NoPadding", List.of(5), 12, 0);
        final var failing = createViewModel(List.of(broken), Runnable::run, Runnable::run);
        assertNotEquals("", failing.errorProperty().get());
        assertNull(failing.resultProperty().get());
        assertFalse(failing.busyProperty().get());
    }

    @Test
    void anUncheckedExceptionOfTheEncryptionIsReported() {
        // a key without any bits is an IllegalArgumentException
        final var broken = new CipherMethod("AES", "GCM", "NoPadding", List.of(0), 12, 0);
        final var failing = createViewModel(List.of(broken), Runnable::run, Runnable::run);
        assertNotEquals("", failing.errorProperty().get());
        assertFalse(failing.busyProperty().get());
    }

    @Test
    void anotherAlgorithmDoesNotWeakenTheKey() {
        for (final var algorithm : List.of("DES", "DESede", "PBEWithMD5AndDES")) {
            this.viewModel.algorithmProperty().set(algorithm);
            assertEquals(32, this.viewModel.getSettings(Optional.empty()).keySize(), algorithm);
            this.viewModel.algorithmProperty().set("AES");
            assertEquals(32, this.viewModel.keySizeProperty().get(), algorithm);
        }
        this.viewModel.algorithmProperty().set("DES");
        this.viewModel.algorithmProperty().set("Blowfish");
        assertEquals(32, this.viewModel.keySizeProperty().get());
    }

    @Test
    void theChosenKeySizeIsKept() {
        this.viewModel.keySizeProperty().set(16);
        this.viewModel.modeProperty().set("CBC");
        assertEquals(16, this.viewModel.keySizeProperty().get());
        this.viewModel.algorithmProperty().set("DESede");
        assertEquals(24, this.viewModel.keySizeProperty().get());
        this.viewModel.algorithmProperty().set("AES");
        assertEquals(16, this.viewModel.keySizeProperty().get());
    }

    @Test
    void itIsBusyUntilTheLastRequestIsFinished() {
        final var tasks = new ArrayDeque<Runnable>();
        final var results = new ArrayDeque<Runnable>();
        final var waiting = createViewModel(METHODS, tasks::add, results::add);
        tasks.remove().run();
        // the worker takes the next text before the first result is shown
        waiting.textProperty().set("a");
        tasks.remove().run();
        results.remove().run();
        assertTrue(waiting.busyProperty().get());
        results.remove().run();
        assertFalse(waiting.busyProperty().get());
        assertEquals("a", waiting.resultProperty().get().decryptedText());
    }

    @Test
    void whileTheWorkerIsBusyOnlyTheLastTextIsKept() {
        final var tasks = new ArrayDeque<Runnable>();
        final var waiting = createViewModel(METHODS, tasks::add, Runnable::run);
        waiting.textProperty().set("a");
        waiting.textProperty().set("ab");
        assertTrue(waiting.busyProperty().get());

        tasks.remove().run();
        assertEquals("ab", waiting.resultProperty().get().decryptedText());
        assertFalse(waiting.busyProperty().get());
        final var result = waiting.resultProperty().get();
        tasks.forEach(Runnable::run);
        assertEquals(result, waiting.resultProperty().get());
    }

    @Test
    void settingsAreTakenOverAndReturned() {
        this.viewModel.applySettings(OTHER_SETTINGS);
        assertEquals(OTHER_SETTINGS, this.viewModel.getSettings(Optional.empty()));
        assertEquals(Outcome.ORIGINAL, this.viewModel.resultProperty().get().outcome());
    }

    @Test
    void unknownValuesInSettingsAreReplaced() {
        this.viewModel.applySettings(OTHER_SETTINGS);
        this.viewModel.applySettings(new Settings(Optional.empty(), true, 6, "ROT13", 1, "none", 7, true,
                DataFormat.HEX, "none", false));
        assertEquals("AES/GCM/NoPadding", this.viewModel.methodProperty().get().transformation());
        assertEquals(Settings.DEFAULTS.iterations(), this.viewModel.iterationsProperty().get());
    }

    private static MainViewModel createViewModel(final List<CipherMethod> methods, final Executor worker,
            final Executor uiThread) {
        return new MainViewModel(methods, KeyDerivation.algorithms(), TextHash.algorithms(), worker, uiThread);
    }
}

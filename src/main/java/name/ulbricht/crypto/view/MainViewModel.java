package name.ulbricht.crypto.view;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import javafx.beans.property.BooleanProperty;
import javafx.beans.property.IntegerProperty;
import javafx.beans.property.ObjectProperty;
import javafx.beans.property.Property;
import javafx.beans.property.ReadOnlyBooleanProperty;
import javafx.beans.property.ReadOnlyBooleanWrapper;
import javafx.beans.property.ReadOnlyObjectProperty;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.ReadOnlyStringProperty;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;

import name.ulbricht.crypto.Messages;
import name.ulbricht.crypto.cipher.CipherMethod;
import name.ulbricht.crypto.hash.TextHash;
import name.ulbricht.crypto.pipeline.Pipeline;
import name.ulbricht.crypto.pipeline.Request;
import name.ulbricht.crypto.pipeline.Result;
import name.ulbricht.crypto.settings.DataFormat;
import name.ulbricht.crypto.settings.Settings;
import name.ulbricht.crypto.settings.WindowState;

/// The state of the main window. Every change of an input runs the [Pipeline] again, in the background; while it
/// runs, only the last change is kept.
final class MainViewModel {

    /// The numbers of iterations to choose from.
    static final List<Integer> ITERATIONS = List.of(1, 1_000, 10_000, 100_000, 600_000, 1_000_000);

    private static final int SALT_LENGTH = 16;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final List<CipherMethod> methods;
    private final Executor worker;
    private final Executor uiThread;
    private final Pipeline pipeline = new Pipeline();
    private final AtomicReference<Request> pending = new AtomicReference<>();

    private final StringProperty text = new SimpleStringProperty(this, "text", Messages.format("sample.text"));
    private final BooleanProperty compress = new SimpleBooleanProperty(this, "compress");
    private final IntegerProperty compressionLevel = new SimpleIntegerProperty(this, "compressionLevel");

    private final ObservableList<String> algorithms = FXCollections.observableArrayList();
    private final ObservableList<String> modes = FXCollections.observableArrayList();
    private final ObservableList<String> paddings = FXCollections.observableArrayList();
    private final ObservableList<Integer> keySizes = FXCollections.observableArrayList();
    private final ObservableList<String> keyDerivations = FXCollections.observableArrayList();
    private final StringProperty algorithm = new SimpleStringProperty(this, "algorithm");
    private final StringProperty mode = new SimpleStringProperty(this, "mode");
    private final StringProperty padding = new SimpleStringProperty(this, "padding");
    private final ObjectProperty<Integer> keySize = new SimpleObjectProperty<>(this, "keySize");
    private final StringProperty keyDerivation = new SimpleStringProperty(this, "keyDerivation");
    private final ObjectProperty<Integer> iterations = new SimpleObjectProperty<>(this, "iterations");
    private final StringProperty password = new SimpleStringProperty(this, "password",
            Messages.format("sample.password"));
    private final BooleanProperty freshIv = new SimpleBooleanProperty(this, "freshIv");
    private final ObjectProperty<DataFormat> format = new SimpleObjectProperty<>(this, "format");
    private final BooleanProperty samePassword = new SimpleBooleanProperty(this, "samePassword", true);
    private final StringProperty decryptionPassword = new SimpleStringProperty(this, "decryptionPassword",
            Messages.format("sample.password"));

    private final BooleanProperty detailsShown = new SimpleBooleanProperty(this, "detailsShown");

    private final ObservableList<String> hashes = FXCollections.observableArrayList();
    private final StringProperty hash = new SimpleStringProperty(this, "hash");
    private final ReadOnlyStringWrapper hashValue = new ReadOnlyStringWrapper(this, "hashValue", "");

    private final ReadOnlyObjectWrapper<CipherMethod> method = new ReadOnlyObjectWrapper<>(this, "method");
    private final ReadOnlyStringWrapper salt = new ReadOnlyStringWrapper(this, "salt", "");
    private final ReadOnlyObjectWrapper<Result> result = new ReadOnlyObjectWrapper<>(this, "result");
    private final ReadOnlyStringWrapper error = new ReadOnlyStringWrapper(this, "error", "");
    private final ReadOnlyBooleanWrapper busy = new ReadOnlyBooleanWrapper(this, "busy");

    private byte[] saltBytes = randomBytes(SALT_LENGTH);
    private byte[] iv = {};
    private boolean updating;

    /// The size of the key the user wants. A method that does not have it uses another one, without changing the wish.
    private int wantedKeySize = Settings.DEFAULTS.keySize();

    /// The request for the current inputs; `null` if they are not complete.
    private Request current;

    /// Creates the state with the default settings.
    ///
    /// @param methods        the methods of encryption to choose from
    /// @param keyDerivations the key derivations to choose from
    /// @param hashes         the hash algorithms to choose from
    /// @param worker         runs the pipeline, one task at a time
    /// @param uiThread       runs what changes the properties
    MainViewModel(final List<CipherMethod> methods, final List<String> keyDerivations,
            final List<String> hashes, final Executor worker, final Executor uiThread) {
        this.methods = List.copyOf(methods);
        this.worker = worker;
        this.uiThread = uiThread;
        this.algorithms.setAll(methods.stream().map(CipherMethod::algorithm).distinct().toList());
        this.keyDerivations.setAll(keyDerivations);
        this.hashes.setAll(hashes);

        this.algorithm.subscribe(this::selectMethod);
        this.mode.subscribe(this::selectMethod);
        this.padding.subscribe(this::selectMethod);
        // before the request is made for the new size
        this.keySize.subscribe(size -> {
            if (!this.updating && size != null) {
                this.wantedKeySize = size;
            }
        });
        for (final var input : List.<Property<?>>of(this.text, this.compress, this.compressionLevel, this.keySize,
                this.keyDerivation, this.iterations, this.password, this.freshIv, this.samePassword,
                this.decryptionPassword)) {
            input.subscribe(this::submit);
        }
        this.text.subscribe(this::updateHash);
        this.hash.subscribe(this::updateHash);
        this.format.subscribe(this::updateHash);
        applySettings(Settings.DEFAULTS);
    }

    /// Takes over settings. A method, key derivation or hash algorithm that does not exist here is replaced by the
    /// first one.
    void applySettings(final Settings settings) {
        changeTogether(() -> {
            this.compress.set(settings.compress());
            this.compressionLevel.set(settings.compressionLevel());
            this.keyDerivation.set(
                    wantedOr(this.keyDerivations, settings.keyDerivation(), this.keyDerivations.getFirst()));
            this.iterations.set(wantedOr(ITERATIONS, settings.iterations(), Settings.DEFAULTS.iterations()));
            this.freshIv.set(settings.freshIv());
            this.format.set(settings.format());
            this.detailsShown.set(settings.details());
            this.hash.set(wantedOr(this.hashes, settings.hash(), this.hashes.getFirst()));
            final var stored = this.methods.stream()
                    .filter(candidate -> candidate.transformation().equals(settings.transformation()))
                    .findFirst().orElse(this.methods.getFirst());
            this.algorithm.set(stored.algorithm());
            this.wantedKeySize = settings.keySize();
            updateChoices(stored.mode(), stored.padding());
        });
    }

    /// Returns the settings to store.
    Settings getSettings(final Optional<WindowState> window) {
        return new Settings(window, this.compress.get(), this.compressionLevel.get(),
                this.method.get().transformation(), this.wantedKeySize, this.keyDerivation.get(),
                this.iterations.get(), this.freshIv.get(), this.format.get(), this.hash.get(),
                this.detailsShown.get());
    }

    /// Hashes the text. This takes no password and no salt, so it does not need the pipeline.
    private void updateHash() {
        if (this.hash.get() != null && this.format.get() != null) {
            this.hashValue.set(this.format.get()
                    .format(TextHash.hash(this.hash.get(), this.text.get().getBytes(StandardCharsets.UTF_8))));
        }
    }

    /// Makes a new salt, and with it a new key.
    void renewSalt() {
        this.saltBytes = randomBytes(this.saltBytes.length);
        submit();
    }

    /// Reacts to a choice of the algorithm, mode or padding.
    private void selectMethod() {
        // a control clears its value while its choices change
        if (this.updating || this.algorithm.get() == null || this.mode.get() == null || this.padding.get() == null) {
            return;
        }
        changeTogether(() -> updateChoices(this.mode.get(), this.padding.get()));
    }

    /// Changes several inputs, but runs the pipeline only once, after the last change.
    private void changeTogether(final Runnable changes) {
        this.updating = true;
        try {
            changes.run();
        } finally {
            this.updating = false;
        }
        submit();
    }

    /// Offers what exists for the algorithm and keeps the wanted values where possible.
    private void updateChoices(final String wantedMode, final String wantedPadding) {
        final var ofAlgorithm = this.methods.stream()
                .filter(candidate -> candidate.algorithm().equals(this.algorithm.get())).toList();
        choose(this.modes, this.mode, valuesOf(ofAlgorithm, CipherMethod::mode), wantedMode);
        final var ofMode = ofAlgorithm.stream()
                .filter(candidate -> candidate.mode().equals(this.mode.get())).toList();
        choose(this.paddings, this.padding, valuesOf(ofMode, CipherMethod::padding), wantedPadding);
        final var selected = ofMode.stream()
                .filter(candidate -> candidate.padding().equals(this.padding.get())).findFirst().orElseThrow();
        choose(this.keySizes, this.keySize, selected.keySizes(), keySizeFor(selected.keySizes()));

        if (!selected.equals(this.method.get())) {
            useMethod(selected);
        }
    }

    /// Changes the method and makes the initialization vector and the salt it needs.
    private void useMethod(final CipherMethod selected) {
        this.method.set(selected);
        this.iv = randomBytes(selected.ivLength());
        final var saltLength = selected.isPasswordBased() ? selected.saltLength() : SALT_LENGTH;
        if (this.saltBytes.length != saltLength) {
            this.saltBytes = randomBytes(saltLength);
        }
    }

    /// Returns the wanted size if it exists, else the default one, else the largest.
    private Integer keySizeFor(final List<Integer> available) {
        if (available.contains(this.wantedKeySize)) {
            return this.wantedKeySize;
        }
        final Integer standard = Settings.DEFAULTS.keySize();
        return available.isEmpty() || available.contains(standard) ? standard : available.getLast();
    }

    private static List<String> valuesOf(final List<CipherMethod> methods,
            final Function<CipherMethod, String> component) {
        return methods.stream().map(component).distinct().toList();
    }

    private static <T> void choose(final ObservableList<T> choices, final Property<T> value, final List<T> available,
            final T wanted) {
        if (!choices.equals(available)) {
            choices.setAll(available);
        }
        final T fallback = available.isEmpty() ? null : available.getFirst();
        value.setValue(wantedOr(available, wanted, fallback));
    }

    private static <T> T wantedOr(final List<T> available, final T wanted, final T fallback) {
        return available.contains(wanted) ? wanted : fallback;
    }

    /// Runs the pipeline with the current inputs.
    private void submit() {
        if (this.updating || !isComplete()) {
            return;
        }
        final var decryption = this.samePassword.get() ? this.password.get() : this.decryptionPassword.get();
        if (this.password.get().isEmpty() || decryption.isEmpty()) {
            reportMissingPassword();
            return;
        }
        if (this.freshIv.get()) {
            this.iv = randomBytes(this.method.get().ivLength());
        }
        this.salt.set(DataFormat.HEX.format(this.saltBytes));
        final var request = createRequest(decryption);
        this.current = request;
        this.busy.set(true);
        this.pending.set(request);
        this.worker.execute(this::runPending);
    }

    private void reportMissingPassword() {
        this.pending.set(null);
        this.current = null;
        this.busy.set(false);
        this.error.set(Messages.format("error.passwordMissing"));
    }

    private Request createRequest(final String passwordToDecrypt) {
        final var level = this.compress.get() ? this.compressionLevel.get() : 0;
        final var size = this.keySize.get() == null ? 0 : this.keySize.get();
        return new Request(this.text.get(), level, this.method.get(), size, this.keyDerivation.get(),
                this.iterations.get(), this.saltBytes, this.iv, this.password.get(), passwordToDecrypt);
    }

    private boolean isComplete() {
        return this.method.get() != null && this.keyDerivation.get() != null && this.iterations.get() != null
                && (this.keySize.get() != null || this.keySizes.isEmpty());
    }

    private void runPending() {
        final var request = this.pending.getAndSet(null);
        if (request == null) {
            // a task before this one has taken the last request
            return;
        }
        try {
            final var finished = this.pipeline.run(request);
            this.uiThread.execute(() -> show(request, finished, ""));
        } catch (final GeneralSecurityException | RuntimeException e) {
            // providers also throw unchecked exceptions, such as ProviderException
            final var message = Messages.format("error.encryption", Objects.toString(e.getMessage(), e.toString()));
            this.uiThread.execute(() -> show(request, null, message));
        }
    }

    /// Shows the outcome of a request. While the next one is running, that of an older one is still worth showing.
    /// If it failed, there is a message instead of a result, which is `null`.
    private void show(final Request request, final Result finished, final String message) {
        if (this.current == null) {
            // a password was removed in the meantime, which has its own message
            return;
        }
        if (request == this.current) {
            this.busy.set(false);
        }
        this.error.set(message);
        if (finished != null) {
            this.result.set(finished);
        }
    }

    private static byte[] randomBytes(final int length) {
        final var bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    StringProperty textProperty() {
        return this.text;
    }

    BooleanProperty compressProperty() {
        return this.compress;
    }

    IntegerProperty compressionLevelProperty() {
        return this.compressionLevel;
    }

    ObservableList<String> getAlgorithms() {
        return this.algorithms;
    }

    StringProperty algorithmProperty() {
        return this.algorithm;
    }

    ObservableList<String> getModes() {
        return this.modes;
    }

    StringProperty modeProperty() {
        return this.mode;
    }

    ObservableList<String> getPaddings() {
        return this.paddings;
    }

    StringProperty paddingProperty() {
        return this.padding;
    }

    ObservableList<Integer> getKeySizes() {
        return this.keySizes;
    }

    ObjectProperty<Integer> keySizeProperty() {
        return this.keySize;
    }

    ObservableList<String> getKeyDerivations() {
        return this.keyDerivations;
    }

    StringProperty keyDerivationProperty() {
        return this.keyDerivation;
    }

    ObjectProperty<Integer> iterationsProperty() {
        return this.iterations;
    }

    StringProperty passwordProperty() {
        return this.password;
    }

    BooleanProperty freshIvProperty() {
        return this.freshIv;
    }

    ObjectProperty<DataFormat> formatProperty() {
        return this.format;
    }

    BooleanProperty samePasswordProperty() {
        return this.samePassword;
    }

    StringProperty decryptionPasswordProperty() {
        return this.decryptionPassword;
    }

    /// Whether the settings that are rarely changed are shown.
    BooleanProperty detailsShownProperty() {
        return this.detailsShown;
    }

    ObservableList<String> getHashes() {
        return this.hashes;
    }

    StringProperty hashProperty() {
        return this.hash;
    }

    /// The hash of the text in the current format.
    ReadOnlyStringProperty hashValueProperty() {
        return this.hashValue.getReadOnlyProperty();
    }

    /// The method that results from the algorithm, mode and padding.
    ReadOnlyObjectProperty<CipherMethod> methodProperty() {
        return this.method.getReadOnlyProperty();
    }

    /// The salt in hexadecimal digits.
    ReadOnlyStringProperty saltProperty() {
        return this.salt.getReadOnlyProperty();
    }

    /// The last result; `null` before the first one.
    ReadOnlyObjectProperty<Result> resultProperty() {
        return this.result.getReadOnlyProperty();
    }

    /// Why the inputs have no result; empty if they have one. The last result is outdated then.
    ReadOnlyStringProperty errorProperty() {
        return this.error.getReadOnlyProperty();
    }

    /// Whether a result is still to come.
    ReadOnlyBooleanProperty busyProperty() {
        return this.busy.getReadOnlyProperty();
    }
}

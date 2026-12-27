package name.ulbricht.crypto.view;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.function.Function;

import javafx.application.Platform;
import javafx.beans.binding.Bindings;
import javafx.beans.value.ObservableValue;
import javafx.collections.ObservableList;
import javafx.css.PseudoClass;
import javafx.fxml.FXML;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Dialog;
import javafx.scene.control.Hyperlink;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.Slider;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TitledPane;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.Pane;

import name.ulbricht.crypto.Messages;
import name.ulbricht.crypto.cipher.CipherCatalog;
import name.ulbricht.crypto.cipher.CipherMethod;
import name.ulbricht.crypto.cipher.KeyDerivation;
import name.ulbricht.crypto.cipher.SecurityLevel;
import name.ulbricht.crypto.hash.TextHash;
import name.ulbricht.crypto.pipeline.Outcome;
import name.ulbricht.crypto.pipeline.Result;
import name.ulbricht.crypto.settings.DataFormat;
import name.ulbricht.crypto.settings.Settings;
import name.ulbricht.crypto.settings.WindowState;

/// Connects the controls of the main window with the [MainViewModel].
public final class MainViewController {

    private static final PseudoClass GOOD = PseudoClass.getPseudoClass("good");
    private static final PseudoClass BAD = PseudoClass.getPseudoClass("bad");

    /// The number of bytes that are shown at most; a text area gets slow with much more.
    private static final int MAX_SHOWN_BYTES = 16_384;

    private final MainViewModel viewModel = new MainViewModel(CipherCatalog.discover(), KeyDerivation.algorithms(),
            TextHash.algorithms(), Executors.newSingleThreadExecutor(Thread.ofPlatform().daemon().factory()),
            Platform::runLater);

    @FXML
    private Parent rootPane;

    @FXML
    private TextArea textArea;
    @FXML
    private Label plainSizeLabel;
    @FXML
    private ComboBox<DataFormat> formatBox;

    @FXML
    private CheckBox compressBox;
    @FXML
    private Pane levelPane;
    @FXML
    private Slider levelSlider;
    @FXML
    private Label levelLabel;
    @FXML
    private Label compressedSizeLabel;
    @FXML
    private TextArea compressedArea;

    @FXML
    private ComboBox<String> algorithmBox;
    @FXML
    private ComboBox<String> modeBox;
    @FXML
    private ComboBox<String> paddingBox;
    @FXML
    private ComboBox<Integer> keySizeBox;
    @FXML
    private Label securityLabel;
    @FXML
    private TitledPane detailsPane;
    @FXML
    private Label summaryLabel;
    @FXML
    private TextField passwordField;
    @FXML
    private ComboBox<String> keyDerivationBox;
    @FXML
    private ComboBox<Integer> iterationsBox;
    @FXML
    private Label keyTimeLabel;
    @FXML
    private Label saltLabel;
    @FXML
    private CheckBox freshIvBox;
    @FXML
    private Label ivLabel;
    @FXML
    private Label encryptedSizeLabel;
    @FXML
    private TextArea encryptedArea;

    @FXML
    private TextField decryptionPasswordField;
    @FXML
    private Hyperlink passwordLink;
    @FXML
    private Label outcomeLabel;
    @FXML
    private TextArea decryptedArea;

    @FXML
    private ComboBox<String> hashBox;
    @FXML
    private Label hashHintLabel;
    @FXML
    private TextArea hashArea;

    /// Creates the controller; the FXML file does this.
    public MainViewController() {
        // the controls are connected in initialize()
    }

    @FXML
    private void initialize() {
        this.textArea.textProperty().bindBidirectional(this.viewModel.textProperty());
        connectCompression();
        connectMethod();
        connectKey();
        connectDetails();
        connectDecryption();
        connectHash();
        connectResult();
    }

    private void connectCompression() {
        this.compressBox.selectedProperty().bindBidirectional(this.viewModel.compressProperty());
        this.levelSlider.valueProperty().bindBidirectional(this.viewModel.compressionLevelProperty());
        this.levelLabel.textProperty().bind(this.viewModel.compressionLevelProperty().asString());
        this.levelPane.disableProperty().bind(this.compressBox.selectedProperty().not());
    }

    private void connectMethod() {
        connect(this.algorithmBox, this.viewModel.getAlgorithms(), Function.identity());
        this.algorithmBox.valueProperty().bindBidirectional(this.viewModel.algorithmProperty());
        connectOptional(this.modeBox, this.viewModel.getModes());
        this.modeBox.valueProperty().bindBidirectional(this.viewModel.modeProperty());
        connectOptional(this.paddingBox, this.viewModel.getPaddings());
        this.paddingBox.valueProperty().bindBidirectional(this.viewModel.paddingProperty());
        connect(this.keySizeBox, this.viewModel.getKeySizes(), this::describeKeySize);
        this.keySizeBox.valueProperty().bindBidirectional(this.viewModel.keySizeProperty());
        this.keySizeBox.disableProperty().bind(Bindings.size(this.viewModel.getKeySizes()).lessThan(2));
        this.securityLabel.setTooltip(new Tooltip());
        this.viewModel.methodProperty().subscribe(this::showMethod);
    }

    private void connectKey() {
        this.passwordField.textProperty().bindBidirectional(this.viewModel.passwordProperty());
        connect(this.keyDerivationBox, this.viewModel.getKeyDerivations(), Function.identity());
        this.keyDerivationBox.valueProperty().bindBidirectional(this.viewModel.keyDerivationProperty());
        this.iterationsBox.getItems().setAll(MainViewModel.ITERATIONS);
        connect(this.iterationsBox, this.iterationsBox.getItems(), count -> Messages.format("iterations", count));
        this.iterationsBox.valueProperty().bindBidirectional(this.viewModel.iterationsProperty());
        this.saltLabel.textProperty().bind(this.viewModel.saltProperty());
        this.freshIvBox.selectedProperty().bindBidirectional(this.viewModel.freshIvProperty());
    }

    private void connectDetails() {
        this.detailsPane.expandedProperty().bindBidirectional(this.viewModel.detailsShownProperty());
        this.summaryLabel.visibleProperty().bind(this.detailsPane.expandedProperty().not());
        this.summaryLabel.managedProperty().bind(this.summaryLabel.visibleProperty());
        for (final var detail : List.<ObservableValue<?>>of(this.viewModel.compressProperty(),
                this.viewModel.compressionLevelProperty(), this.viewModel.keySizeProperty(),
                this.viewModel.keyDerivationProperty(), this.viewModel.iterationsProperty())) {
            detail.subscribe(this::showSummary);
        }
    }

    private void connectDecryption() {
        this.decryptionPasswordField.textProperty().bindBidirectional(this.viewModel.decryptionPasswordProperty());
        this.decryptionPasswordField.visibleProperty().bind(this.viewModel.samePasswordProperty().not());
        this.decryptionPasswordField.managedProperty().bind(this.decryptionPasswordField.visibleProperty());
        this.viewModel.samePasswordProperty().subscribe(same -> this.passwordLink.setText(
                Messages.format(same ? "decryption.otherPassword" : "decryption.samePassword")));
    }

    private void connectHash() {
        connect(this.hashBox, this.viewModel.getHashes(), Function.identity());
        this.hashBox.valueProperty().bindBidirectional(this.viewModel.hashProperty());
        this.hashArea.textProperty().bind(this.viewModel.hashValueProperty());
        this.viewModel.hashProperty().subscribe(this::showHashHint);
    }

    private void connectResult() {
        this.formatBox.getItems().setAll(DataFormat.values());
        connect(this.formatBox, this.formatBox.getItems(), format -> Messages.format("format." + format.name()));
        this.formatBox.valueProperty().bindBidirectional(this.viewModel.formatProperty());
        this.viewModel.formatProperty().subscribe(this::showResult);
        this.viewModel.resultProperty().subscribe(this::showResult);
        this.viewModel.errorProperty().subscribe(this::showResult);
    }

    /// Takes over settings.
    ///
    /// @param settings the settings
    public void applySettings(final Settings settings) {
        this.viewModel.applySettings(settings);
    }

    /// Returns the settings to store.
    ///
    /// @param window the state of the window, empty if it is not known
    /// @return the settings
    public Settings getSettings(final Optional<WindowState> window) {
        return this.viewModel.getSettings(window);
    }

    /// Moves the focus to the text and the caret to its end, ready for typing.
    public void focusText() {
        this.textArea.requestFocus();
        this.textArea.end();
    }

    MainViewModel getViewModel() {
        return this.viewModel;
    }

    @FXML
    private void handleExit() {
        Platform.exit();
    }

    @FXML
    private void handleAbout() {
        final var dialog = new Dialog<ButtonType>();
        dialog.setDialogPane(new AboutPane(AboutInfo.ofRuntime()));
        dialog.initOwner(this.rootPane.getScene().getWindow());
        dialog.setTitle(Messages.format("about.title"));
        dialog.showAndWait();
    }

    @FXML
    private void handleRenewSalt() {
        this.viewModel.renewSalt();
    }

    @FXML
    private void handlePasswordLink() {
        final var same = this.viewModel.samePasswordProperty();
        same.set(!same.get());
        this.passwordLink.setVisited(false);
        if (!same.get()) {
            this.decryptionPasswordField.requestFocus();
            this.decryptionPasswordField.selectAll();
        }
    }

    /// Shows choices that an algorithm may not have.
    private static void connectOptional(final ComboBox<String> box, final ObservableList<String> choices) {
        connect(box, choices, value -> value.isEmpty() ? Messages.format("choice.none") : value);
        box.disableProperty().bind(Bindings.size(choices).lessThan(2));
    }

    private static <T> void connect(final ComboBox<T> box, final ObservableList<T> choices,
            final Function<T, String> description) {
        box.setItems(choices);
        box.setCellFactory(_ -> new DescribedCell<>(description));
        box.setButtonCell(new DescribedCell<>(description));
    }

    private String describeKeySize(final int size) {
        return Messages.format("keySize", this.viewModel.methodProperty().get().keyBits(size));
    }

    private void showMethod(final CipherMethod method) {
        // the same size in bytes may have another number of bits now: new cells describe it again
        connect(this.keySizeBox, this.viewModel.getKeySizes(), this::describeKeySize);
        this.keyDerivationBox.setDisable(method.isPasswordBased());
        final var level = method.securityLevel();
        this.securityLabel.setText(Messages.format("security.short." + level.name()));
        this.securityLabel.getTooltip().setText(Messages.format("security." + level.name()));
        mark(this.securityLabel, ratingOf(level));
        this.freshIvBox.setDisable(method.ivLength() == 0);
        showSummary();
    }

    private static Rating ratingOf(final SecurityLevel level) {
        return switch (level) {
            case AUTHENTICATED -> Rating.GOOD;
            case UNAUTHENTICATED -> Rating.NEUTRAL;
            case PATTERNS, OUTDATED -> Rating.BAD;
        };
    }

    /// Names the values of the details, for when they are not shown.
    private void showSummary() {
        final var method = this.viewModel.methodProperty().get();
        final var keySize = this.viewModel.keySizeProperty().get();
        final var values = new ArrayList<String>();
        if (!method.mode().isEmpty()) {
            values.add(method.mode());
        }
        if (keySize != null) {
            values.add(describeKeySize(keySize));
        }
        if (!method.isPasswordBased()) {
            values.add(this.viewModel.keyDerivationProperty().get());
        }
        values.add(Messages.format("details.iterations", this.viewModel.iterationsProperty().get()));
        if (this.viewModel.compressProperty().get()) {
            values.add(Messages.format("details.level", this.viewModel.compressionLevelProperty().get()));
        }
        this.summaryLabel.setText(String.join(", ", values));
    }

    private void showHashHint(final String algorithm) {
        final var outdated = algorithm != null && TextHash.isOutdated(algorithm);
        this.hashHintLabel.setText(Messages.format(outdated ? "hash.outdated" : "hash.hint"));
        mark(this.hashHintLabel, outdated ? Rating.BAD : Rating.NEUTRAL);
    }

    private void showResult() {
        final var error = this.viewModel.errorProperty().get();
        final var result = this.viewModel.resultProperty().get();
        if (error.isEmpty() && result != null) {
            this.plainSizeLabel.setText(Messages.format("size", result.plain().length));
            showCompression(result);
            showEncryption(result);
            showDecryption(result);
        } else {
            // nothing of the last result fits the inputs any more
            clearResult();
            this.outcomeLabel.setText(error);
            mark(this.outcomeLabel, Rating.BAD);
        }
    }

    private void clearResult() {
        List.of(this.plainSizeLabel, this.compressedSizeLabel, this.encryptedSizeLabel, this.keyTimeLabel,
                this.ivLabel).forEach(label -> label.setText(""));
        List.of(this.compressedArea, this.encryptedArea, this.decryptedArea).forEach(TextArea::clear);
    }

    private void showCompression(final Result result) {
        if (result.request().isCompressed()) {
            this.compressedSizeLabel.setText(describeSize(result.compressed().length, result.plain().length));
            this.compressedArea.setText(describe(result.compressed()));
        } else {
            this.compressedSizeLabel.setText(Messages.format("compression.skipped"));
            this.compressedArea.setText("");
        }
    }

    private void showEncryption(final Result result) {
        final var iv = result.request().iv();
        this.keyTimeLabel.setText(Messages.format("keyTime", result.keyTime().toMillis()));
        this.ivLabel.setText(iv.length == 0 ? Messages.format("choice.none") : DataFormat.HEX.format(iv));
        this.encryptedSizeLabel.setText(describeSize(result.encrypted().length, result.plain().length));
        this.encryptedArea.setText(describe(result.encrypted()));
    }

    private void showDecryption(final Result result) {
        this.decryptedArea.setText(result.decryptedText());
        this.outcomeLabel.setText(Messages.format("outcome." + result.outcome().name()));
        mark(this.outcomeLabel, result.outcome() == Outcome.ORIGINAL ? Rating.GOOD : Rating.BAD);
    }

    /// Describes a size, also in relation to that of the text; an empty text has no relation.
    private static String describeSize(final int size, final int plain) {
        final var bytes = Messages.format("size", size);
        return plain == 0 ? bytes : Messages.format("size.relative", bytes, (double) size / plain);
    }

    private String describe(final byte[] data) {
        final var format = this.viewModel.formatProperty().get();
        return data.length <= MAX_SHOWN_BYTES ? format.format(data)
                : format.format(Arrays.copyOf(data, MAX_SHOWN_BYTES)) + " …";
    }

    private static void mark(final Node node, final Rating rating) {
        node.pseudoClassStateChanged(GOOD, rating == Rating.GOOD);
        node.pseudoClassStateChanged(BAD, rating == Rating.BAD);
    }

    /// How the style sheet highlights a label.
    private enum Rating {
        GOOD, NEUTRAL, BAD
    }

    /// A line of a combo box that describes its value.
    private static final class DescribedCell<T> extends ListCell<T> {

        private final Function<T, String> description;

        DescribedCell(final Function<T, String> description) {
            this.description = description;
        }

        @Override
        protected void updateItem(final T item, final boolean empty) {
            super.updateItem(item, empty);
            setText(empty || item == null ? "" : this.description.apply(item));
        }
    }
}

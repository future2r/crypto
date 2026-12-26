package name.ulbricht.crypto.view;

import javafx.fxml.FXML;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;

/// The content of the About dialog. Its layout, the icon and the fixed texts are in the FXML file; this class
/// fills in the values.
final class AboutPane extends DialogPane {

    @FXML
    private Label versionLabel;
    @FXML
    private Label javaLabel;
    @FXML
    private Label javaFxLabel;
    @FXML
    private Label operatingSystemLabel;

    /// Creates the content.
    ///
    /// @param about the values to show
    AboutPane(final AboutInfo about) {
        Fxml.loadInto(this);
        // a dialog takes over the stylesheets of its owner's scene, but not those of the main window's root pane
        getStylesheets().add(MainView.getStylesheet());
        this.versionLabel.setText(about.version());
        this.javaLabel.setText(about.java());
        this.javaFxLabel.setText(about.javaFx());
        this.operatingSystemLabel.setText(about.operatingSystem());
    }
}

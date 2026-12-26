/// Crypto: shows how text is compressed and encrypted with the algorithms of the JDK.
///
/// The only runtime dependency besides the JDK is JavaFX.
module name.ulbricht.crypto {
    requires java.prefs;

    requires javafx.controls;
    requires javafx.fxml;

    // Only the JavaFX launcher needs access, to create the application class
    exports name.ulbricht.crypto to javafx.graphics;

    opens name.ulbricht.crypto.view to javafx.fxml;
}

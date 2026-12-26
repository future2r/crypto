package name.ulbricht.crypto;

import java.io.IOException;
import java.util.Optional;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Screen;
import javafx.stage.Stage;

import name.ulbricht.crypto.settings.SettingsStore;
import name.ulbricht.crypto.settings.WindowState;
import name.ulbricht.crypto.view.MainView;
import name.ulbricht.crypto.view.MainViewController;

/// The JavaFX application; [Main] launches it.
public final class CryptoApp extends Application {

    private static final double WINDOW_WIDTH = 920;
    private static final double WINDOW_HEIGHT = 650;
    private static final double MIN_WINDOW_WIDTH = 800;
    private static final double MIN_WINDOW_HEIGHT = 420;

    /// The part of the window that has to be on a screen, so that it can be reached with the mouse.
    private static final double MIN_VISIBLE_SIZE = 100;

    private final SettingsStore store = new SettingsStore();
    private Stage stage;
    private MainViewController controller;

    /// The window as it is, or as it was before it was maximized.
    private WindowState window;

    /// Creates the application; JavaFX calls this before [#start(Stage)].
    public CryptoApp() {
        // all set-up happens in start(Stage)
    }

    @Override
    public void start(final Stage primaryStage) throws IOException {
        final var settings = this.store.load();
        final var loader = MainView.load();
        final Parent root = loader.getRoot();
        this.controller = loader.getController();
        this.controller.applySettings(settings);
        this.stage = primaryStage;

        // On small or highly scaled screens, leave room for the title bar and the taskbar.
        final var screen = Screen.getPrimary().getVisualBounds();
        primaryStage.setScene(new Scene(root,
                Math.min(WINDOW_WIDTH, screen.getWidth() * 0.9), Math.min(WINDOW_HEIGHT, screen.getHeight() * 0.85)));
        AppIcons.apply(primaryStage);
        primaryStage.setTitle(Messages.format("application.title"));
        primaryStage.setMinWidth(MIN_WINDOW_WIDTH);
        primaryStage.setMinHeight(MIN_WINDOW_HEIGHT);
        settings.window().filter(CryptoApp::isReachable).ifPresent(this::restoreWindow);
        primaryStage.show();
        this.controller.focusText();
        trackWindow();
    }

    @Override
    public void stop() {
        if (this.controller != null) {
            this.store.save(this.controller.getSettings(Optional.ofNullable(this.window)
                    .map(state -> new WindowState(state.x(), state.y(), state.width(), state.height(),
                            this.stage.isMaximized()))));
        }
    }

    private static boolean isReachable(final WindowState state) {
        return !Screen.getScreensForRectangle(state.x() + state.width() / 2 - MIN_VISIBLE_SIZE / 2, state.y(),
                MIN_VISIBLE_SIZE, 1).isEmpty();
    }

    private void restoreWindow(final WindowState state) {
        this.stage.setX(state.x());
        this.stage.setY(state.y());
        this.stage.setWidth(state.width());
        this.stage.setHeight(state.height());
        this.window = state;
        this.stage.setMaximized(state.maximized());
    }

    private void trackWindow() {
        // When the window is maximized, its position changes first: look at it when all events have arrived.
        this.stage.xProperty().subscribe(_ -> Platform.runLater(this::recordWindow));
        this.stage.yProperty().subscribe(_ -> Platform.runLater(this::recordWindow));
        this.stage.widthProperty().subscribe(_ -> Platform.runLater(this::recordWindow));
        this.stage.heightProperty().subscribe(_ -> Platform.runLater(this::recordWindow));
    }

    private void recordWindow() {
        // position and size of a maximized or minimized window are not those to restore
        if (!this.stage.isMaximized() && !this.stage.isIconified()) {
            this.window = new WindowState(this.stage.getX(), this.stage.getY(), this.stage.getWidth(),
                    this.stage.getHeight(), false);
        }
    }
}

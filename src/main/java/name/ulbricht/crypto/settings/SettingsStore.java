package name.ulbricht.crypto.settings;

import java.util.Optional;
import java.util.prefs.BackingStoreException;
import java.util.prefs.Preferences;

/// Keeps the [Settings] in the preferences of the user. Missing and damaged values are replaced by defaults.
public final class SettingsStore {

    private static final String NODE = "name/ulbricht/crypto";
    private static final String WINDOW = "window";

    private static final System.Logger LOGGER = System.getLogger(SettingsStore.class.getName());

    private final Preferences preferences = Preferences.userRoot().node(NODE);

    /// Creates a store for the current user.
    public SettingsStore() {
        // the node is created by its field
    }

    /// Loads the settings.
    ///
    /// @return the stored values, with defaults for what is missing
    public Settings load() {
        final var defaults = Settings.DEFAULTS;
        return new Settings(loadWindow(), this.preferences.getBoolean("compress", defaults.compress()),
                this.preferences.getInt("compressionLevel", defaults.compressionLevel()),
                this.preferences.get("transformation", defaults.transformation()),
                this.preferences.getInt("keySize", defaults.keySize()),
                this.preferences.get("keyDerivation", defaults.keyDerivation()),
                this.preferences.getInt("iterations", defaults.iterations()),
                this.preferences.getBoolean("freshIv", defaults.freshIv()), loadFormat(),
                this.preferences.get("hash", defaults.hash()),
                this.preferences.getBoolean("details", defaults.details()));
    }

    /// Stores the settings.
    ///
    /// @param settings the values to store
    public void save(final Settings settings) {
        settings.window().ifPresent(this::saveWindow);
        this.preferences.putBoolean("compress", settings.compress());
        this.preferences.putInt("compressionLevel", settings.compressionLevel());
        this.preferences.put("transformation", settings.transformation());
        this.preferences.putInt("keySize", settings.keySize());
        this.preferences.put("keyDerivation", settings.keyDerivation());
        this.preferences.putInt("iterations", settings.iterations());
        this.preferences.putBoolean("freshIv", settings.freshIv());
        this.preferences.put("format", settings.format().name());
        this.preferences.put("hash", settings.hash());
        this.preferences.putBoolean("details", settings.details());
        try {
            this.preferences.flush();
        } catch (final BackingStoreException e) {
            LOGGER.log(System.Logger.Level.WARNING, "The settings cannot be stored", e);
        }
    }

    private Optional<WindowState> loadWindow() {
        final var node = this.preferences.node(WINDOW);
        final var window = new WindowState(node.getDouble("x", Double.NaN), node.getDouble("y", Double.NaN),
                node.getDouble("width", Double.NaN), node.getDouble("height", Double.NaN),
                node.getBoolean("maximized", false));
        return Optional.of(window).filter(SettingsStore::isComplete);
    }

    private static boolean isComplete(final WindowState window) {
        // a sum is finite only if every value is
        return Double.isFinite(window.x() + window.y() + window.width() + window.height())
                && window.width() > 0 && window.height() > 0;
    }

    private void saveWindow(final WindowState window) {
        final var node = this.preferences.node(WINDOW);
        node.putDouble("x", window.x());
        node.putDouble("y", window.y());
        node.putDouble("width", window.width());
        node.putDouble("height", window.height());
        node.putBoolean("maximized", window.maximized());
    }

    private DataFormat loadFormat() {
        try {
            return DataFormat.valueOf(this.preferences.get("format", Settings.DEFAULTS.format().name()));
        } catch (IllegalArgumentException _) {
            return Settings.DEFAULTS.format();
        }
    }
}

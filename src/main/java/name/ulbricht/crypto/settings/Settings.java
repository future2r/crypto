package name.ulbricht.crypto.settings;

import java.util.Optional;

import name.ulbricht.crypto.pipeline.Deflate;

/// What the application remembers. The text and the passwords are never stored.
///
/// @param window           the window, empty before the first run
/// @param compress         whether the text is compressed
/// @param compressionLevel the level of the compression
/// @param transformation   the method of encryption, such as `AES/GCM/NoPadding`
/// @param keySize          the size of the key in bytes
/// @param keyDerivation    the name of the key derivation
/// @param iterations       the iterations of the key derivation
/// @param freshIv          whether every change gets a new initialization vector
/// @param format           how the ciphertext is shown
/// @param hash             the name of the hash algorithm
/// @param details          whether the details of the encryption are shown
public record Settings(Optional<WindowState> window, boolean compress, int compressionLevel, String transformation,
        int keySize, String keyDerivation, int iterations, boolean freshIv, DataFormat format,
        String hash, boolean details) {

    /// The settings of the first run.
    public static final Settings DEFAULTS = new Settings(Optional.empty(), true, 6, "AES/GCM/NoPadding", 32,
            "PBKDF2WithHmacSHA256", 100_000, true, DataFormat.HEX, "SHA-256", false);

    /// Creates settings; a level of compression that does not exist is replaced by the nearest one.
    public Settings {
        compressionLevel = Math.clamp(compressionLevel, Deflate.MIN_LEVEL, Deflate.MAX_LEVEL);
    }
}

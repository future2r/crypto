package name.ulbricht.crypto.pipeline;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.DataFormatException;

import javax.crypto.SecretKey;

import name.ulbricht.crypto.cipher.KeyDerivation;
import name.ulbricht.crypto.cipher.TextCipher;

/// Compresses, encrypts, decrypts and decompresses a text.
///
/// The last keys are kept, as making them is slow on purpose. An instance must be used by one thread at a time.
public final class Pipeline {

    private static final int MAX_KEYS = 8;

    private record KeyId(String algorithm, int keySize, String derivation, int iterations, String salt,
            String password) {
    }

    private record TimedKey(SecretKey key, Duration time) {
    }

    private record Decryption(Outcome outcome, String text) {
    }

    private final Map<KeyId, TimedKey> keys = new LinkedHashMap<>();

    /// Creates a pipeline without any keys.
    public Pipeline() {
        // keys are made when they are needed
    }

    /// Runs all steps. A wrong password for the decryption is not an error, but an outcome.
    ///
    /// @param request the text and the settings
    /// @return the data after every step
    /// @throws GeneralSecurityException if the method does not accept the settings, such as the size of the key
    public Result run(final Request request) throws GeneralSecurityException {
        final var plain = request.text().getBytes(StandardCharsets.UTF_8);
        final var compressed = request.isCompressed() ? Deflate.compress(plain, request.compressionLevel()) : plain;

        final var key = keyFor(request, request.password());
        final var start = System.nanoTime();
        final var encrypted = cipher(request, key.key()).encrypt(compressed);
        final var time = request.method().isPasswordBased() ? Duration.ofNanos(System.nanoTime() - start) : key.time();

        final var decryption = decrypt(request, encrypted, plain);
        return new Result(request, plain, compressed, encrypted, time, decryption.outcome(), decryption.text());
    }

    private Decryption decrypt(final Request request, final byte[] encrypted, final byte[] plain) {
        final byte[] decrypted;
        try {
            decrypted = cipher(request, keyFor(request, request.decryptionPassword()).key()).decrypt(encrypted);
        } catch (GeneralSecurityException _) {
            return new Decryption(Outcome.REJECTED, "");
        }
        final byte[] result;
        try {
            result = request.isCompressed() ? Deflate.decompress(decrypted) : decrypted;
        } catch (DataFormatException _) {
            return new Decryption(Outcome.NOT_DECOMPRESSIBLE, "");
        }
        final var outcome = Arrays.equals(plain, result) ? Outcome.ORIGINAL : Outcome.WRONG_TEXT;
        return new Decryption(outcome, new String(result, StandardCharsets.UTF_8));
    }

    private static TextCipher cipher(final Request request, final SecretKey key) {
        return new TextCipher(request.method(), key, request.salt(), request.iterations(), request.iv());
    }

    private TimedKey keyFor(final Request request, final String password) throws GeneralSecurityException {
        final var id = new KeyId(request.method().algorithm(), request.keySize(), request.keyDerivation(),
                request.iterations(), HexFormat.of().formatHex(request.salt()), password);
        final var known = this.keys.get(id);
        if (known != null) {
            return known;
        }
        final var start = System.nanoTime();
        final var key = KeyDerivation.derive(request.method(), request.keySize(), request.keyDerivation(), password,
                request.salt(), request.iterations());
        final var made = new TimedKey(key, Duration.ofNanos(System.nanoTime() - start));
        if (this.keys.size() == MAX_KEYS) {
            this.keys.remove(this.keys.keySet().iterator().next());
        }
        this.keys.put(id, made);
        return made;
    }
}

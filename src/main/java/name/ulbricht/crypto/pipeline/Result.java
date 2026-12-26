package name.ulbricht.crypto.pipeline;

import java.time.Duration;

/// The data after every step of a [Pipeline].
///
/// @param request       the request it belongs to
/// @param plain         the text in UTF-8
/// @param compressed    the compressed text; the same as `plain` without compression
/// @param encrypted     the ciphertext
/// @param keyTime       the time it took to make the key; for a password-based method, with the encryption
/// @param outcome       the outcome of the decryption
/// @param decryptedText the text after decryption; empty if there is none
public record Result(Request request, byte[] plain, byte[] compressed, byte[] encrypted, Duration keyTime,
        Outcome outcome, String decryptedText) {
}

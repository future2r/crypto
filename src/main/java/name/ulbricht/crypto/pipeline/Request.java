package name.ulbricht.crypto.pipeline;

import name.ulbricht.crypto.cipher.CipherMethod;

/// All that decides about the result of a [Pipeline].
///
/// @param text               the text to encrypt
/// @param compressionLevel   the level of [Deflate]; 0 to encrypt without compression
/// @param method             the method of encryption
/// @param keySize            the size of the key in bytes; not used by password-based methods
/// @param keyDerivation      the name of the key derivation; not used by password-based methods
/// @param iterations         the iterations to make the key
/// @param salt               the salt to make the key
/// @param iv                 the initialization vector, of the length the method needs
/// @param password           the password to encrypt
/// @param decryptionPassword the password to decrypt
public record Request(String text, int compressionLevel, CipherMethod method, int keySize, String keyDerivation,
        int iterations, byte[] salt, byte[] iv, String password, String decryptionPassword) {

    /// Returns whether the text is compressed.
    ///
    /// @return `true` if it is
    public boolean isCompressed() {
        return this.compressionLevel > 0;
    }
}

package name.ulbricht.crypto.cipher;

import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEParameterSpec;

/// Encrypts and decrypts data with a [CipherMethod].
///
/// @param method     the method
/// @param key        the key
/// @param salt       the salt; only used by password-based methods
/// @param iterations the iterations to make the key; only used by password-based methods
/// @param iv         the initialization vector, of the length the method needs
public record TextCipher(CipherMethod method, SecretKey key, byte[] salt, int iterations, byte[] iv) {

    private static final int GCM_TAG_BITS = 128;

    /// The counter of the first block, as in the encryption of RFC 8439.
    private static final int CHACHA20_COUNTER = 1;

    /// Encrypts data.
    ///
    /// @param data the data
    /// @return the encrypted data
    /// @throws GeneralSecurityException if the method does not accept the key or the data
    public byte[] encrypt(final byte[] data) throws GeneralSecurityException {
        return run(Cipher.ENCRYPT_MODE, data);
    }

    /// Decrypts data.
    ///
    /// @param data the encrypted data
    /// @return the decrypted data; may be wrong if the method does not detect a wrong key
    /// @throws GeneralSecurityException if the method detects that the key or the data is wrong
    public byte[] decrypt(final byte[] data) throws GeneralSecurityException {
        return run(Cipher.DECRYPT_MODE, data);
    }

    private byte[] run(final int operation, final byte[] data) throws GeneralSecurityException {
        final var cipher = Cipher.getInstance(this.method.transformation());
        cipher.init(operation, this.key, parameters());
        return cipher.doFinal(data);
    }

    private AlgorithmParameterSpec parameters() {
        final var ivSpec = this.method.ivLength() == 0 ? null : new IvParameterSpec(this.iv);
        if (this.method.isPasswordBased()) {
            return new PBEParameterSpec(this.salt, this.iterations, ivSpec);
        }
        if ("GCM".equals(this.method.mode())) {
            return new GCMParameterSpec(GCM_TAG_BITS, this.iv);
        }
        if ("ChaCha20".equals(this.method.algorithm())) {
            return new ChaCha20ParameterSpec(this.iv, CHACHA20_COUNTER);
        }
        return ivSpec;
    }
}

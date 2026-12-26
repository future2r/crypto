package name.ulbricht.crypto.cipher;

import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.List;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/// Makes keys from passwords.
public final class KeyDerivation {

    private static final String PREFIX = "PBKDF2With";

    private KeyDerivation() {
    }

    /// Returns the key derivations of the Java runtime.
    ///
    /// @return the names of the algorithms, sorted
    public static List<String> algorithms() {
        return Arrays.stream(Security.getProviders())
                .flatMap(provider -> provider.getServices().stream())
                .filter(service -> "SecretKeyFactory".equals(service.getType()))
                .map(Provider.Service::getAlgorithm)
                .filter(algorithm -> algorithm.startsWith(PREFIX))
                .distinct()
                .sorted()
                .toList();
    }

    /// Makes the key for a method. A password-based method only wraps the password, as it does the derivation itself.
    ///
    /// @param method     the method
    /// @param keySize    the size of the key in bytes; not used by password-based methods
    /// @param algorithm  the key derivation; not used by password-based methods
    /// @param password   the password
    /// @param salt       the salt; not used by password-based methods
    /// @param iterations the number of iterations; not used by password-based methods
    /// @return the key
    /// @throws GeneralSecurityException if the algorithm does not exist or does not accept the values
    public static SecretKey derive(final CipherMethod method, final int keySize, final String algorithm,
            final String password, final byte[] salt, final int iterations) throws GeneralSecurityException {
        final var characters = password.toCharArray();
        if (method.isPasswordBased()) {
            return SecretKeyFactory.getInstance(method.algorithm()).generateSecret(new PBEKeySpec(characters));
        }
        final var specification = new PBEKeySpec(characters, salt, iterations, keySize * Byte.SIZE);
        final var derived = SecretKeyFactory.getInstance(algorithm).generateSecret(specification);
        return new SecretKeySpec(derived.getEncoded(), method.algorithm());
    }
}

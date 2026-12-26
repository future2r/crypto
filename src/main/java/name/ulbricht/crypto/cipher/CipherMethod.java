package name.ulbricht.crypto.cipher;

import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

/// A cipher that encrypts text of any length with a key made from a password.
///
/// @param algorithm  the name of the algorithm, such as `AES`
/// @param mode       the mode of operation, such as `GCM`; empty if the algorithm has none to choose
/// @param padding    the padding, such as `PKCS5Padding`; empty if the algorithm has none to choose
/// @param keySizes   the sizes of the keys in bytes, ascending; empty if the algorithm makes the key itself
/// @param ivLength   the length of the initialization vector in bytes; 0 if there is none
/// @param saltLength the length of the salt the algorithm needs to make its key; 0 if it does not make the key
public record CipherMethod(String algorithm, String mode, String padding, List<Integer> keySizes, int ivLength,
        int saltLength) {

    private static final List<String> OUTDATED = List.of("DES", "RC2", "RC4", "ARCFOUR", "Blowfish");

    /// Creates a method.
    public CipherMethod {
        Objects.requireNonNull(algorithm);
        Objects.requireNonNull(mode);
        Objects.requireNonNull(padding);
        keySizes = List.copyOf(keySizes);
    }

    /// Returns the name under which the Java runtime knows the method.
    ///
    /// @return the transformation, such as `AES/GCM/NoPadding`
    public String transformation() {
        return String.join("/", Stream.of(this.algorithm, this.mode, this.padding)
                .filter(part -> !part.isEmpty()).toList());
    }

    /// Returns whether the algorithm makes its key itself, from the password and a salt.
    ///
    /// @return `true` for password-based encryption, `false` if the key has to be derived before
    public boolean isPasswordBased() {
        return isPasswordBasedName(this.algorithm);
    }

    static boolean isPasswordBasedName(final String algorithm) {
        return algorithm.startsWith("PBE");
    }

    /// Returns the number of bits of a key that have an effect. The keys of DES contain a parity bit in every byte.
    ///
    /// @param keySize the size of the key in bytes
    /// @return the bits
    public int keyBits(final int keySize) {
        return keySize * (this.algorithm.startsWith("DES") ? 7 : 8);
    }

    /// Returns how much protection the method gives.
    ///
    /// @return the level
    public SecurityLevel securityLevel() {
        if (OUTDATED.stream().anyMatch(this.algorithm::contains)) {
            return SecurityLevel.OUTDATED;
        }
        if ("ECB".equals(this.mode)) {
            return SecurityLevel.PATTERNS;
        }
        return "GCM".equals(this.mode) || this.algorithm.contains("Poly1305")
                ? SecurityLevel.AUTHENTICATED
                : SecurityLevel.UNAUTHENTICATED;
    }
}

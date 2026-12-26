package name.ulbricht.crypto.hash;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

/// Makes hashes: values of a fixed length that identify data, but from which it cannot be recovered.
public final class TextHash {

    private static final Set<String> OUTDATED = Set.of("MD2", "MD5", "SHA-1");

    private TextHash() {
    }

    /// Returns the hash algorithms of the Java runtime.
    ///
    /// @return the names, sorted; the outdated ones are the last
    public static List<String> algorithms() {
        return Arrays.stream(Security.getProviders())
                .flatMap(provider -> provider.getServices().stream())
                .filter(service -> "MessageDigest".equals(service.getType()))
                .map(Provider.Service::getAlgorithm)
                .distinct()
                .sorted(Comparator.comparing(TextHash::isOutdated).thenComparing(Comparator.naturalOrder()))
                .toList();
    }

    /// Returns whether an algorithm is broken: different data with the same hash can be made on purpose.
    ///
    /// @param algorithm the name of the algorithm
    /// @return `true` if it should not be used any more
    public static boolean isOutdated(final String algorithm) {
        return OUTDATED.contains(algorithm);
    }

    /// Makes the hash of data.
    ///
    /// @param algorithm one of [#algorithms()]
    /// @param data      the data
    /// @return the hash
    /// @throws IllegalArgumentException if the algorithm does not exist
    public static byte[] hash(final String algorithm, final byte[] data) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalArgumentException(e);
        }
    }
}

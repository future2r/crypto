package name.ulbricht.crypto.cipher;

import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/// Finds the ciphers of the Java runtime.
///
/// The security providers name their algorithms, modes and paddings, but not which combinations work, for which key
/// sizes, and what they need. So every combination encrypts and decrypts samples; those that succeed are the methods.
/// This leaves out ciphers for key pairs, such as RSA, and those that accept only certain lengths of the text.
/// The variants of CFB and OFB with a segment size, such as `CFB8`, are left out as well: there are hundreds of them.
public final class CipherCatalog {

    /// Sizes of keys to try, in bytes.
    private static final List<Integer> KEY_SIZES = List.of(5, 8, 16, 24, 32, 56, 128);

    /// Lengths of salts to try: the older password-based algorithms accept only the shorter one.
    private static final List<Integer> SALT_LENGTHS = List.of(16, 8);

    /// Less than, more than and exactly a block, whatever its size.
    private static final List<Integer> SAMPLE_LENGTHS = List.of(0, 1, 16, 33);

    /// The modes that encrypt keys, not text, and those with a segment size.
    private static final Pattern IGNORED_MODES = Pattern.compile("KWP?|[CO]FB\\d+");

    /// The best known modes, which come first.
    private static final List<String> COMMON_MODES = List.of("GCM", "CBC", "CTR", "ECB");

    /// Spelling of the paddings, which the providers write in capitals.
    private static final List<String> PADDINGS = List.of("NoPadding", "PKCS5Padding", "ISO10126Padding");

    /// A combination that may work.
    private record Candidate(String algorithm, String mode, String padding) {

        String transformation() {
            return this.mode.isEmpty() ? this.algorithm : this.algorithm + "/" + this.mode + "/" + this.padding;
        }

        CipherMethod withKeys(final List<Integer> keySizes, final int ivLength) {
            return new CipherMethod(this.algorithm, this.mode, this.padding, keySizes, ivLength, 0);
        }

        CipherMethod withSalt(final int saltLength, final int ivLength) {
            return new CipherMethod(this.algorithm, this.mode, this.padding, List.of(), ivLength, saltLength);
        }
    }

    private CipherCatalog() {
    }

    /// Finds all methods.
    ///
    /// @return the methods; those of an algorithm follow each other, the password-based algorithms are the last
    public static List<CipherMethod> discover() {
        return candidates().stream()
                .map(CipherCatalog::probe)
                .flatMap(Optional::stream)
                .sorted(Comparator.comparing(CipherMethod::isPasswordBased)
                        .thenComparing(CipherMethod::algorithm, String.CASE_INSENSITIVE_ORDER)
                        .thenComparingInt(method -> modeRank(method.mode())))
                .toList();
    }

    private static int modeRank(final String mode) {
        final var index = COMMON_MODES.indexOf(mode);
        return index < 0 ? COMMON_MODES.size() : index;
    }

    private static Set<Candidate> candidates() {
        final var services = Arrays.stream(Security.getProviders())
                .flatMap(provider -> provider.getServices().stream())
                .filter(service -> "Cipher".equals(service.getType()))
                .toList();
        final var algorithms = services.stream().map(Provider.Service::getAlgorithm).collect(Collectors.toSet());
        final var candidates = new LinkedHashSet<Candidate>();
        for (final var service : services) {
            if (!hasFixedKeySize(service.getAlgorithm(), algorithms)) {
                candidates.addAll(candidatesOf(service));
            }
        }
        candidates.removeIf(candidate -> IGNORED_MODES.matcher(candidate.mode()).matches());
        return candidates;
    }

    /// Returns whether a name is that of another algorithm with a fixed key size, as `AES_128` is for `AES`.
    private static boolean hasFixedKeySize(final String name, final Set<String> algorithms) {
        final var algorithm = name.split("/")[0];
        final var family = algorithm.replaceFirst("_\\d+$", "");
        return !family.equals(algorithm) && algorithms.contains(family);
    }

    private static List<Candidate> candidatesOf(final Provider.Service service) {
        final var name = service.getAlgorithm();
        final var parts = name.split("/");
        if (parts.length == 3) {
            return List.of(new Candidate(parts[0], parts[1], parts[2]));
        }
        if (CipherMethod.isPasswordBasedName(name) || service.getAttribute("SupportedModes") == null) {
            // such a name may contain a slash, as in PBEWithHmacSHA512/256AndAES_128
            return List.of(new Candidate(name, "", ""));
        }
        return combinations(service);
    }

    private static List<Candidate> combinations(final Provider.Service service) {
        final var paddings = Optional.ofNullable(service.getAttribute("SupportedPaddings")).orElse("NOPADDING");
        final var combinations = new ArrayList<Candidate>();
        for (final var mode : service.getAttribute("SupportedModes").split("\\|")) {
            for (final var padding : paddings.split("\\|")) {
                combinations.add(new Candidate(service.getAlgorithm(), mode, spell(padding)));
            }
        }
        return combinations;
    }

    private static String spell(final String padding) {
        return PADDINGS.stream().filter(name -> name.toUpperCase(Locale.ROOT).equals(padding)).findFirst()
                .orElse(padding);
    }

    private static Optional<CipherMethod> probe(final Candidate candidate) {
        return CipherMethod.isPasswordBasedName(candidate.algorithm()) ? probeWithPassword(candidate)
                : probeWithKeys(candidate);
    }

    private static Optional<CipherMethod> probeWithKeys(final Candidate candidate) {
        final var keySizes = new ArrayList<Integer>();
        var ivLength = 0;
        for (final var keySize : KEY_SIZES) {
            final var key = new SecretKeySpec(new byte[keySize], candidate.algorithm());
            try {
                final var cipher = initialize(candidate, key, null);
                final var length = cipher.getIV() == null ? 0 : cipher.getIV().length;
                if (worksWithSamples(candidate.withKeys(List.of(keySize), length), key)) {
                    keySizes.add(keySize);
                    ivLength = length;
                }
            } catch (GeneralSecurityException | RuntimeException _) {
                // not a key of this algorithm, or a combination that does not exist
            }
        }
        return keySizes.isEmpty() ? Optional.empty() : Optional.of(candidate.withKeys(keySizes, ivLength));
    }

    private static Optional<CipherMethod> probeWithPassword(final Candidate candidate) {
        for (final var saltLength : SALT_LENGTHS) {
            try {
                final var unknownIv = candidate.withSalt(saltLength, 0);
                final var key = KeyDerivation.derive(unknownIv, 0, "", "password", new byte[0], 1);
                final var cipher = initialize(candidate, key, new PBEParameterSpec(new byte[saltLength], 1));
                final var method = candidate.withSalt(saltLength, passwordBasedIvLength(cipher));
                if (worksWithSamples(method, key)) {
                    return Optional.of(method);
                }
            } catch (GeneralSecurityException | RuntimeException _) {
                // try the next length
            }
        }
        return Optional.empty();
    }

    private static int passwordBasedIvLength(final Cipher cipher) throws GeneralSecurityException {
        final var parameters = cipher.getParameters().getParameterSpec(PBEParameterSpec.class);
        return parameters.getParameterSpec() instanceof final IvParameterSpec iv ? iv.getIV().length : 0;
    }

    private static Cipher initialize(final Candidate candidate, final SecretKey key, final PBEParameterSpec parameters)
            throws GeneralSecurityException {
        final var cipher = Cipher.getInstance(candidate.transformation());
        cipher.init(Cipher.ENCRYPT_MODE, key, parameters);
        return cipher;
    }

    private static boolean worksWithSamples(final CipherMethod method, final SecretKey key)
            throws GeneralSecurityException {
        final var cipher = new TextCipher(method, key, new byte[method.saltLength()], 1, new byte[method.ivLength()]);
        for (final var length : SAMPLE_LENGTHS) {
            final var sample = new byte[length];
            Arrays.fill(sample, (byte) 'x');
            if (!Arrays.equals(sample, cipher.decrypt(cipher.encrypt(sample)))) {
                return false;
            }
        }
        return true;
    }
}

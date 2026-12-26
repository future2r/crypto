package name.ulbricht.crypto.cipher;

/// How much protection a cipher gives.
public enum SecurityLevel {

    /// Keeps the text secret and detects every change of the ciphertext.
    AUTHENTICATED,

    /// Keeps the text secret, but does not reliably detect a changed ciphertext.
    UNAUTHENTICATED,

    /// Encrypts equal blocks of the text to equal blocks, so that patterns stay visible.
    PATTERNS,

    /// Uses an algorithm that is broken or whose keys or blocks are too short today.
    OUTDATED
}

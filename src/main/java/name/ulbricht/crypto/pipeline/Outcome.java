package name.ulbricht.crypto.pipeline;

/// What became of the text after decryption.
public enum Outcome {

    /// The text is the original one.
    ORIGINAL,

    /// The method accepted the password, but the text is wrong.
    WRONG_TEXT,

    /// The method refused to decrypt.
    REJECTED,

    /// The method accepted the password, but the result cannot be decompressed.
    NOT_DECOMPRESSIBLE
}

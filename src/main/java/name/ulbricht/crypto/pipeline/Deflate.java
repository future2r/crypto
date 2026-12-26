package name.ulbricht.crypto.pipeline;

import java.io.ByteArrayOutputStream;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/// Compresses data with Deflate in the zlib format, the only compression of the Java runtime.
public final class Deflate {

    /// The fastest level.
    public static final int MIN_LEVEL = Deflater.BEST_SPEED;

    /// The level with the smallest result.
    public static final int MAX_LEVEL = Deflater.BEST_COMPRESSION;

    private static final int BUFFER_SIZE = 8192;

    private Deflate() {
    }

    /// Compresses data.
    ///
    /// @param data  the data
    /// @param level the level, from [#MIN_LEVEL] to [#MAX_LEVEL]
    /// @return the compressed data
    public static byte[] compress(final byte[] data, final int level) {
        try (var deflater = new Deflater(level)) {
            deflater.setInput(data);
            deflater.finish();
            final var output = new ByteArrayOutputStream();
            final var buffer = new byte[BUFFER_SIZE];
            while (!deflater.finished()) {
                output.write(buffer, 0, deflater.deflate(buffer));
            }
            return output.toByteArray();
        }
    }

    /// Decompresses data.
    ///
    /// @param data the compressed data
    /// @return the original data
    /// @throws DataFormatException if this is not completely compressed data
    public static byte[] decompress(final byte[] data) throws DataFormatException {
        try (var inflater = new Inflater()) {
            inflater.setInput(data);
            final var output = new ByteArrayOutputStream();
            final var buffer = new byte[BUFFER_SIZE];
            while (!inflater.finished()) {
                final var length = inflater.inflate(buffer);
                if (length == 0 && !inflater.finished()) {
                    throw new DataFormatException("Incomplete data");
                }
                output.write(buffer, 0, length);
            }
            return output.toByteArray();
        }
    }
}

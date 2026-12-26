package name.ulbricht.crypto.settings;

import java.util.Base64;
import java.util.HexFormat;

/// How data is shown as text.
public enum DataFormat {

    /// Two hexadecimal digits for every byte, separated by spaces.
    HEX,

    /// Four characters for every three bytes.
    BASE64;

    /// Shows data as text.
    ///
    /// @param data the data
    /// @return the text
    public String format(final byte[] data) {
        return switch (this) {
            case HEX -> HexFormat.ofDelimiter(" ").formatHex(data);
            case BASE64 -> Base64.getEncoder().encodeToString(data);
        };
    }
}

package ai.anomalousvectors.tools.burp.testutils;

import java.util.HexFormat;

/**
 * Supplies precompressed Brotli payloads without a platform-specific test encoder.
 *
 * <p>The bytes were generated with Brotli4j 1.24.0's default encoder from the documented UTF-8
 * JSON. Each call returns an independent array; callers may mutate it without changing other
 * fixtures. These factories are thread-safe and do not load native libraries.</p>
 */
public final class BrotliFixtures {
    private BrotliFixtures() {}

    /**
     * Returns a Brotli stream containing {@code {"ok":true}}.
     *
     * @return newly allocated compressed bytes
     */
    public static byte[] okJson() {
        return HexFormat.of().parseHex("0b05807b226f6b223a747275657d03");
    }

    /**
     * Returns a Brotli stream containing {@code {"metric":42}}.
     *
     * @return newly allocated compressed bytes
     */
    public static byte[] metricJson() {
        return HexFormat.of().parseHex("0b06807b226d6574726963223a34327d03");
    }
}

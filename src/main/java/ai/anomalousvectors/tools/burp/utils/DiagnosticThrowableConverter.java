package ai.anomalousvectors.tools.burp.utils;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

import ch.qos.logback.classic.pattern.ThrowableHandlingConverter;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.classic.spi.StackTraceElementProxy;
import ch.qos.logback.classic.spi.ThrowableProxy;

/**
 * Renders backend exception diagnostics through the shared redaction boundary.
 *
 * <p>Logback recognizes this converter as the throwable renderer, so it does not append an
 * unredacted exception afterward. Each invocation owns its traversal state. Cause and suppressed
 * exceptions retain their types and useful frames within a 16 KiB envelope, with explicit
 * truncation markers for unusually large or cyclic graphs.</p>
 */
public final class DiagnosticThrowableConverter extends ThrowableHandlingConverter {
    private static final int MAX_BYTES = 16 * 1024;
    private static final int MAX_THROWABLES = 16;
    private static final int MAX_FRAMES = 16;

    /**
     * Returns a redacted exception graph, or empty text for an event without a throwable.
     *
     * @param event backend event; {@code null} produces empty text
     * @return bounded diagnostic with a terminating newline when nonempty
     */
    @Override
    public String convert(ILoggingEvent event) {
        if (event == null || event.getThrowableProxy() == null) return "";
        String newline = System.lineSeparator();
        return render(event.getThrowableProxy(), MAX_BYTES - newline.length()) + newline;
    }

    /**
     * Returns safe stack text before an extension-owned error reaches any logging appender.
     *
     * <p>The caller can log the returned string without exposing the original throwable to a
     * custom backend pattern. No throwable or traversal state is retained after this call.</p>
     *
     * @param failure exception to render; {@code null} produces empty text
     * @return redacted diagnostic bounded by 16 KiB, without a trailing newline
     */
    public static String render(Throwable failure) {
        return failure == null ? "" : render(new ThrowableProxy(failure), MAX_BYTES);
    }

    private static String render(IThrowableProxy failure, int maxBytes) {
        StringBuilder text = new StringBuilder(1024);
        Set<IThrowableProxy> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        append(text, failure, "", seen);
        return DiagnosticText.multiLine(text.toString(), maxBytes);
    }

    private static void append(StringBuilder text, IThrowableProxy failure, String label,
            Set<IThrowableProxy> seen) {
        if (failure == null) return;
        if (failure.isCyclic()) {
            text.append(label).append("[cyclic exception reference]\n");
            return;
        }
        if (seen.size() >= MAX_THROWABLES || text.length() >= MAX_BYTES || !seen.add(failure)) {
            text.append(label).append("[exception graph truncated]\n");
            return;
        }
        text.append(label).append(DiagnosticText.singleLine(failure.getClassName(), 256))
                .append(": ").append(DiagnosticText.preview(failure.getMessage(), DiagnosticText.EXCEPTION_BYTES))
                .append('\n');
        StackTraceElementProxy[] frames = failure.getStackTraceElementProxyArray();
        if (frames != null) {
            int count = Math.min(frames.length, MAX_FRAMES);
            for (int i = 0; i < count && text.length() < MAX_BYTES; i++) {
                text.append("\tat ").append(DiagnosticText.singleLine(
                        String.valueOf(frames[i].getStackTraceElement()), 512)).append('\n');
            }
            if (frames.length > count) text.append("\t... [frames truncated]\n");
        }
        append(text, failure.getCause(), "Caused by: ", seen);
        IThrowableProxy[] suppressed = failure.getSuppressed();
        if (suppressed != null) {
            for (int i = 0; i < suppressed.length; i++) {
                if (seen.size() >= MAX_THROWABLES || text.length() >= MAX_BYTES) {
                    text.append("Suppressed: ... [exception graph truncated]\n");
                    break;
                }
                append(text, suppressed[i], "Suppressed: ", seen);
            }
        }
    }
}

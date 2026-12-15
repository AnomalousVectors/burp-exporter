package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

/**
 * Propagates export-run ownership through queued logs, reporters, and destination delivery.
 *
 * <p>Unscoped shutdown paths remain allowed. Snapshot flush tasks and traffic workers install
 * their captured token so downstream accounting can reject a late outcome after Stop or a
 * subsequent Start. Live producers capture ownership before deferred preparation.</p>
 *
 * <p>The context is thread-local and is not inherited by child threads. Its methods are safe to
 * call concurrently because each thread owns its own context value.</p>
 */
public final class ExportRunContext {

    private static final ThreadLocal<ExportRunToken> TOKEN = new ThreadLocal<>();
    private static final ThreadLocal<Boolean> DRAIN = new ThreadLocal<>();

    private ExportRunContext() {}

    /**
     * Returns the originating context token, or captures the active run for an unscoped caller.
     *
     * <p>A stale installed token is preserved, never rebound to a newer active run.</p>
     *
     * @return originating token, possibly invalid when export is stopped
     */
    public static ExportRunToken captureToken() {
        ExportRunToken token = TOKEN.get();
        return token == null ? RuntimeConfig.currentExportRunToken() : token;
    }

    /**
     * Runs work in its originating context only when that run remains active at entry.
     *
     * <p>Exceptions propagate and the previous context is restored. Downstream I/O and mutable
     * reporter state must still reject stale ownership after a blocking operation returns.</p>
     *
     * @param token token captured before queueing or source acquisition
     * @param work synchronous work to execute; must not be null
     */
    public static void run(ExportRunToken token, Runnable work) {
        if (RuntimeConfig.isExportRunActive(token)) {
            call(token, () -> { work.run(); return null; });
        }
    }

    /**
     * Runs work with {@code token} installed on the current thread.
     *
     * <p>A null token creates an unscoped context. Nested calls restore the previous token in a
     * {@code finally} block. Exceptions from {@code work} propagate unchanged after restoration.</p>
     *
     * @param token captured export-run token
     * @param work work to execute; must not be {@code null}
     * @param <T> result type
     * @return result from {@code work}
     * @throws NullPointerException if {@code work} is {@code null}
     */
    public static <T> T call(ExportRunToken token, Supplier<T> work) {
        ExportRunToken previous = TOKEN.get();
        TOKEN.set(token);
        try {
            return work.get();
        } finally {
            if (previous == null) {
                TOKEN.remove();
            } else {
                TOKEN.set(previous);
            }
        }
    }

    /**
     * Runs accepted destination delivery through the owning run's bounded Stop drain.
     *
     * <p>Unlike ordinary producer work, already accepted delivery may finish while Stop is
     * draining that same generation. A newer Start or completed Stop revokes this permission.
     * Nested calls restore the previous permission and token even when the supplier throws.</p>
     *
     * @param token originating run
     * @param work accepted delivery, not new source capture
     * @param <T> result type
     * @return supplier result; downstream operations must check {@link #isStale()}
     */
    public static <T> T callForDrain(ExportRunToken token, Supplier<T> work) {
        Boolean previous = DRAIN.get();
        DRAIN.set(Boolean.TRUE);
        try {
            return call(token, work);
        } finally {
            if (previous == null) DRAIN.remove();
            else DRAIN.set(previous);
        }
    }

    private static boolean ownsStopDrain(ExportRunToken token) {
        return Boolean.TRUE.equals(DRAIN.get()) && token != null && token.isValid()
                && RuntimeConfig.isExportStopping()
                && !RuntimeConfig.currentExportRunToken().isValid()
                && token.equals(RuntimeConfig.lastInvalidatedExportRunToken());
    }

    /**
     * Returns whether mutations are allowed for the current asynchronous context.
     *
     * @return {@code true} for unscoped work, an active run, or its explicitly owned Stop drain
     */
    public static boolean allowsRunMutation() {
        ExportRunToken token = TOKEN.get();
        return token == null || RuntimeConfig.isExportRunActive(token) || ownsStopDrain(token);
    }

    /**
     * Returns the token installed on the current thread.
     *
     * @return scoped token, or {@code null} for ordinary live/shutdown work
     */
    public static ExportRunToken currentToken() {
        return TOKEN.get();
    }

    /**
     * Returns whether the current thread carries a stale export-run token.
     *
     * @return {@code true} when scoped work owns neither an active run nor its accepted Stop drain
     */
    public static boolean isStale() {
        return !allowsRunMutation();
    }
}

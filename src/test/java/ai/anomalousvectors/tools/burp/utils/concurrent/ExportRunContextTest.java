package ai.anomalousvectors.tools.burp.utils.concurrent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.search.BatchSizeController;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;

/** Verifies stale snapshot contexts cannot update adaptive controllers or emit their logs. */
class ExportRunContextTest {

    @AfterEach
    void resetRuntime() {
        RuntimeConfig.resetExportRunForTests();
        BulkByteBudget.resetForStart();
    }

    @Test
    void staleContextSuppressesLateAdaptiveAndLogMutationAfterNextStart() {
        RuntimeConfig.setExportRunning(true);
        ExportRunToken oldToken = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportRunning(true);

        BatchSizeController batchController = BatchSizeController.isolatedController();
        int batchBefore = batchController.getCurrentBatchSize();
        BulkByteBudget.resetForStart();
        long bytesBefore = BulkByteBudget.currentMaxBytes();
        AtomicInteger logCalls = new AtomicInteger();
        Logger.LogListener listener = (level, message) -> logCalls.incrementAndGet();
        Logger.registerListener(listener);
        try {
            ExportRunContext.call(oldToken, () -> {
                batchController.recordFailure(batchBefore);
                BulkByteBudget.recordFailure();
                return null;
            });
        } finally {
            Logger.unregisterListener(listener);
        }

        assertThat(batchController.getCurrentBatchSize()).isEqualTo(batchBefore);
        assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(bytesBefore);
        assertThat(logCalls).hasValue(0);
    }

    @Test
    void capturedTasksNeverRebindAStaleContextToTheNextRun() {
        RuntimeConfig.setExportRunning(true);
        ExportRunToken old = ExportRunContext.captureToken();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportRunning(true);
        ExportRunToken active = ExportRunContext.captureToken();
        AtomicInteger calls = new AtomicInteger();
        ExportRunContext.run(old, calls::incrementAndGet);
        ExportRunContext.call(old, () -> {
            assertThat(ExportRunContext.captureToken()).isEqualTo(old);
            ExportRunContext.run(ExportRunContext.captureToken(), calls::incrementAndGet);
            return null;
        });
        ExportRunContext.run(active, () -> {
            assertThat(ExportRunContext.currentToken()).isEqualTo(active);
            calls.incrementAndGet();
        });
        assertThat(calls).hasValue(1);
        assertThat(ExportRunContext.currentToken()).isNull();
        assertThatThrownBy(() -> ExportRunContext.run(active, () -> {
            throw new IllegalStateException("expected");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(ExportRunContext.currentToken()).isNull();
    }

    @Test
    void call_restoresNestedAndExceptionalThreadContext() {
        RuntimeConfig.setExportRunning(true);
        ExportRunToken outer = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportRunning(true);
        ExportRunToken inner = RuntimeConfig.currentExportRunToken();

        ExportRunContext.call(outer, () -> {
            assertThat(ExportRunContext.currentToken()).isEqualTo(outer);
            ExportRunContext.call(inner, () -> {
                assertThat(ExportRunContext.currentToken()).isEqualTo(inner);
                return null;
            });
            assertThat(ExportRunContext.currentToken()).isEqualTo(outer);
            return null;
        });
        assertThat(ExportRunContext.currentToken()).isNull();
        assertThat(ExportRunContext.allowsRunMutation()).isTrue();

        assertThatThrownBy(() -> ExportRunContext.call(inner, () -> {
            throw new IllegalStateException("expected");
        })).isInstanceOf(IllegalStateException.class);
        assertThat(ExportRunContext.currentToken()).isNull();
        assertThat(ExportRunContext.allowsRunMutation()).isTrue();
    }

    @Test
    void acceptedDrainPermissionExpiresAtStopCompletionOrNewStart() {
        RuntimeConfig.setExportRunning(true);
        var token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.invalidateExportRun();
        ExportRunContext.call(token, () -> {
            assertThat(ExportRunContext.isStale()).isTrue();
            return null;
        });
        ExportRunContext.callForDrain(token, () -> {
            assertThat(ExportRunContext.isStale()).isFalse();
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
            assertThat(ExportRunContext.isStale()).isTrue();
            return null;
        });
        assertThat(ExportRunContext.currentToken()).isNull();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
        ExportRunContext.callForDrain(token, () -> {
            assertThat(ExportRunContext.isStale()).isTrue();
            return null;
        });
    }
}

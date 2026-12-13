package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.AbstractMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

class SingleDocumentDeliveryTest {

    private ExportRunToken token;

    @BeforeEach
    void startRun() {
        RuntimeConfig.resetExportRunForTests();
        RuntimeConfig.setExportRunning(true);
        token = RuntimeConfig.currentExportRunToken();
    }

    @AfterEach
    void clearRun() {
        SingleDocumentDelivery.finish(token);
        RuntimeConfig.resetExportRunForTests();
    }

    @Test
    void idleAndZeroBudgetNeverWait() {
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, -1L)).isFalse();
        SingleDocumentDelivery.finish(token);
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L)).isTrue();
    }

    @Test
    void allAcceptedOperationsMustFinish() {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        SingleDocumentDelivery.finish(token);
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
        SingleDocumentDelivery.finish(token);
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
    }

    @Test
    void completionWakesTheOwningStopWithoutAStoredDelay() throws Exception {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        beginStop();
        CountDownLatch entered = new CountDownLatch(1);
        CompletableFuture<Boolean> waiter = CompletableFuture.supplyAsync(() -> {
            entered.countDown();
            return SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L);
        });
        try {
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
            SingleDocumentDelivery.finish(token);
            assertThat(waiter.get(5, TimeUnit.SECONDS)).isTrue();
        } finally {
            SingleDocumentDelivery.finish(token);
            waiter.get(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void expiredStopBudgetOverridesTheRequestedWait() {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);
        // No Stop deadline has been opened, so there is no remaining lifecycle budget.
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L)).isFalse();
    }

    @Test
    void requestedTimeoutDoesNotForgetPendingDelivery() {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 1L)).isFalse();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
    }

    @Test
    void interruptionWakesTheRegisteredWaiter() throws Exception {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        beginStop();
        CountDownLatch entered = new CountDownLatch(1);
        CompletableFuture<Boolean> result = new CompletableFuture<>();
        Thread waiter = new Thread(() -> {
            entered.countDown();
            boolean idle = SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L);
            result.complete(!idle && Thread.currentThread().isInterrupted());
        }, "single-delivery-test-stop");
        RuntimeConfig.beginExportStopWorker(waiter);
        try {
            waiter.start();
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            waiter.interrupt();
            assertThat(result.get(5, TimeUnit.SECONDS)).isTrue();
        } finally {
            waiter.interrupt();
            waiter.join(5_000L);
            RuntimeConfig.endExportStopWorker(waiter);
        }
    }

    @Test
    void forceAbortDoesNotCancelOrForgetThePendingOperation() {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        beginStop();
        RuntimeConfig.requestExportStopForceAbort();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L)).isFalse();
        RuntimeConfig.clearExportStopForceAbort();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
    }

    @Test
    void interruptionIsPreserved() {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        beginStop();
        Thread.currentThread().interrupt();
        try {
            assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L)).isFalse();
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void normalAdmissionClosesButOwnedShutdownDiagnosticsRemainAllowed() {
        beginStop();
        assertThat(SingleDocumentDelivery.begin(token, false)).isFalse();
        boolean admitted = ExportRunContext.callForDrain(token,
                () -> SingleDocumentDelivery.begin(token, true));
        assertThat(admitted).isTrue();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
    }

    @Test
    void replacementRunDoesNotWaitForOrAcceptItsPredecessor() {
        assertThat(SingleDocumentDelivery.begin(token, false)).isTrue();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportRunning(true);
        assertThat(SingleDocumentDelivery.begin(token, false)).isFalse();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 5_000L)).isFalse();
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(
                RuntimeConfig.currentExportRunToken(), 0L)).isTrue();
    }

    @Test
    void exceptionalPreparationReleasesDeliveryOwnership() {
        Map<String, Object> brokenDocument = new AbstractMap<>() {
            @Override
            public Set<Entry<String, Object>> entrySet() {
                throw new IllegalStateException("fixture preparation failure");
            }
        };
        assertThatThrownBy(() -> SearchClientWrapper.pushDocument(
                "", "tool-burp-exporter", "exporter", brokenDocument))
                .isInstanceOf(IllegalStateException.class);
        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
    }

    private static void beginStop() {
        RuntimeConfig.beginExportStop();
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);
    }
}

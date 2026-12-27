package ai.anomalousvectors.tools.burp.utils.concurrent;

import static java.util.concurrent.TimeUnit.NANOSECONDS;

import java.util.concurrent.atomic.LongAccumulator;
import java.util.concurrent.atomic.LongAdder;

/**
 * Bounded timings for one startup engine turn. Estimation and admission run under the source
 * cursor lock. Preparation can overlap both, as can flush work. Only the coordinator reads the
 * summary, after builders and accepted flushes have settled.
 */
final class StartupSliceTiming {
    private long estimateNanos;
    private long longestEstimateNanos;
    private long firstEstimateNanos;
    private int expiredEstimates;
    private long expiredEstimateNanos;
    private long expiredAdmissionNanos;
    private long admissionNanos;
    private final LongAccumulator longestPreparation = new LongAccumulator(Long::max, 0L);
    private final LongAdder fitNanos = new LongAdder();
    private int finalChunkDocs;
    private int partialPolls;
    private int noFlushTimeouts;
    private long partialPendingNanos;
    private long partialNoFlushNanos;
    private long noFlushAtPollStart;
    private long noFlushTimeoutNanos;
    private int readyPolls;
    private int completedDuringPoll;
    private long drainNanos;
    private SnapshotExportEngine.Result result;
    private HistoryEstimateTiming history;

    HistoryEstimateTiming historyEstimates() {
        if (history == null) history = new HistoryEstimateTiming(System::nanoTime);
        return history;
    }

    void admission(int index, long estimate, long admission, boolean expired) {
        // A yielded slot is the first estimate in its lane's next turn.
        if (index == 0) firstEstimateNanos = estimate;
        if (expired) {
            expiredEstimates++;
            expiredEstimateNanos += estimate;
            expiredAdmissionNanos += admission;
        }
        estimateNanos += estimate;
        longestEstimateNanos = Math.max(longestEstimateNanos, estimate);
        admissionNanos += admission;
    }

    void prepared(long nanos) {
        longestPreparation.accumulate(nanos);
    }

    void fitted(long nanos) {
        fitNanos.add(nanos);
    }

    void beginPartialPoll() {
        noFlushAtPollStart = partialNoFlushNanos;
    }

    // A wakeup can retire the last flush partway through one poll's timeout.
    void partialWait(long nanos, boolean pending) {
        if (pending) partialPendingNanos += nanos;
        else partialNoFlushNanos += nanos;
    }

    void partialTimeout(boolean pending) {
        partialPolls++;
        if (!pending) {
            noFlushTimeouts++;
            noFlushTimeoutNanos += partialNoFlushNanos - noFlushAtPollStart;
        }
    }

    void finalChunk(int documents) {
        finalChunkDocs = documents;
    }

    // A finished flush still holds reservations until the coordinator accepts its outcome.
    void completedFlushPoll(boolean alreadyDone) {
        if (alreadyDone) readyPolls++;
        else completedDuringPoll++;
    }

    void finish(SnapshotExportEngine.Result settled, long finalWaitNanos) {
        result = settled;
        drainNanos = finalWaitNanos;
    }

    String summary() {
        if (result == null) return "";
        return " estimateMs=" + NANOSECONDS.toMillis(estimateNanos)
                + " maxEstimateMs=" + NANOSECONDS.toMillis(longestEstimateNanos)
                + " admissionMs=" + NANOSECONDS.toMillis(admissionNanos)
                + " prepareMs=" + result.buildCpuMs()
                + " maxPrepareMs=" + NANOSECONDS.toMillis(longestPreparation.get())
                + " fitMs=" + NANOSECONDS.toMillis(fitNanos.sum())
                + " buildWallMs=" + result.buildWallMs()
                + " chunks=" + result.chunks()
                + " partialPolls=" + partialPolls
                + " readyPolls=" + readyPolls
                + " completedDuringPoll=" + completedDuringPoll
                + " finalChunkDocs=" + finalChunkDocs
                + " drainMs=" + NANOSECONDS.toMillis(drainNanos)
                + " firstEstimateUs=" + NANOSECONDS.toMicros(firstEstimateNanos)
                + " expiredEstimates=" + expiredEstimates
                + " expiredEstimateUs=" + NANOSECONDS.toMicros(expiredEstimateNanos)
                + " expiredAdmissionMs=" + NANOSECONDS.toMillis(expiredAdmissionNanos)
                + " partialPendingMs=" + NANOSECONDS.toMillis(partialPendingNanos)
                + " partialNoFlushMs=" + NANOSECONDS.toMillis(partialNoFlushNanos)
                + " noFlushTimeouts=" + noFlushTimeouts
                + " noFlushTimeoutMs=" + NANOSECONDS.toMillis(noFlushTimeoutNanos)
                + (history == null ? "" : history.summary());
    }
}

package ai.anomalousvectors.tools.burp.utils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class RollingSuccessWindowTest {

    @Test
    void repeatedShortReadsPreserveSamplesForTheLongerWindow() {
        AtomicLong now = new AtomicLong();
        RollingSuccessWindow window = new RollingSuccessWindow(60_000, now::get);
        window.record(600);
        now.set(20_000);

        assertThat(window.ratePerSecond(60_000)).isEqualTo(10.0);
        assertThat(window.ratePerSecond(10_000)).isZero();
        assertThat(window.ratePerSecond(10_000)).isZero();
        assertThat(window.ratePerSecond(60_000)).isEqualTo(10.0);
    }

    @Test
    void windowsIncludeBothEndpointsAndExpireOnlyTheirOwnOlderSamples() {
        AtomicLong now = new AtomicLong();
        RollingSuccessWindow window = new RollingSuccessWindow(60_000, now::get);
        window.record(60);
        now.set(50_000);
        window.record(30);
        now.set(60_000);
        window.record(12);

        assertThat(window.ratePerSecond(10_000)).isEqualTo(4.2);
        assertThat(window.ratePerSecond(60_000)).isEqualTo(1.7);
        now.incrementAndGet();
        assertThat(window.ratePerSecond(60_000)).isEqualTo(0.7);
        assertThat(window.ratePerSecond(10_000)).isEqualTo(1.2);
        now.set(120_001);
        assertThat(window.ratePerSecond(60_000)).isZero();
    }

    @Test
    void denseMillisecondWindowRetainsBoundaryAndReusesExpiredSlots() {
        AtomicLong now = new AtomicLong();
        RollingSuccessWindow window = new RollingSuccessWindow(60_000, now::get);
        for (int millisecond = 0; millisecond <= 60_000; millisecond++) {
            now.set(millisecond);
            window.record(1);
        }
        assertThat(window.ratePerSecond(60_000)).isEqualTo(60_001 / 60.0);
        now.incrementAndGet();
        window.record(7);
        assertThat(window.ratePerSecond(60_000)).isEqualTo(60_007 / 60.0);
        assertThat(window.ratePerSecond(10_000)).isEqualTo(10_007 / 10.0);
    }

    @Test
    void sameMillisecondCountsAggregateAndResetDoesNotReusePriorRunCounts() {
        AtomicLong now = new AtomicLong(-1_000);
        RollingSuccessWindow window = new RollingSuccessWindow(60_000, now::get);
        window.record(20);
        window.record(40);
        window.record(0);
        window.record(-10);
        assertThat(window.ratePerSecond(60_000)).isEqualTo(1.0);
        window.reset();
        assertThat(window.ratePerSecond(60_000)).isZero();
        window.record(30);
        assertThat(window.ratePerSecond(10_000)).isEqualTo(3.0);
    }

    @Test
    void concurrentWritersPreserveEverySameMillisecondSuccess() throws Exception {
        RollingSuccessWindow window = new RollingSuccessWindow(60_000, () -> 100L);
        CompletableFuture<?>[] writers = new CompletableFuture<?>[4];
        for (int index = 0; index < writers.length; index++) {
            writers[index] = CompletableFuture.runAsync(() -> {
                for (int count = 0; count < 250; count++) window.record(1);
            });
        }
        CompletableFuture.allOf(writers).get(5, TimeUnit.SECONDS);
        assertThat(window.ratePerSecond(10_000)).isEqualTo(100.0);
        assertThat(window.ratePerSecond(60_000)).isEqualTo(1_000 / 60.0);
    }

    @Test
    void rejectsUnsupportedWindowSizes() {
        assertThatIllegalArgumentException().isThrownBy(() -> new RollingSuccessWindow(0));
        assertThatIllegalArgumentException().isThrownBy(() -> new RollingSuccessWindow(Integer.MAX_VALUE));
        RollingSuccessWindow window = new RollingSuccessWindow(60_000, () -> 0L);
        assertThatIllegalArgumentException().isThrownBy(() -> window.ratePerSecond(0));
        assertThatIllegalArgumentException().isThrownBy(() -> window.ratePerSecond(60_001));
    }
}

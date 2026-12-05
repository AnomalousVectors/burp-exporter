package ai.anomalousvectors.tools.burp.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import burp.api.montoya.logging.Logging;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DiagnosticThrowableConverterTest {
    @TempDir
    Path temporaryDirectory;

    @Test
    void packagedBackendRedactsThrowableGraphsWithoutDuplicatingPanelOrBurpEvents() throws Exception {
        String testClasses = Path.of(getClass().getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        String montoya = Path.of(Logging.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
        String classpath = testClasses + File.pathSeparator + System.getProperty("burp.exporter.packagedJar")
                + File.pathSeparator + montoya;
        Path log = temporaryDirectory.resolve("throwable-policy.log");
        Process child = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Xmx96m", "-Djava.awt.headless=true", "-cp", classpath, Probe.class.getName())
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertThat(child.waitFor(30, TimeUnit.SECONDS)).isTrue();
            String output = Files.readString(log, StandardCharsets.UTF_8);
            assertThat(child.exitValue()).as(output).isZero();
            assertThat(output).contains("throwable-policy passed", "Caused by:", "Suppressed:",
                    "DiagnosticThrowableConverterTest", "frames truncated", "cyclic exception reference");
            assertThat(output).doesNotContain("synthetic-top-secret", "synthetic-cause-secret",
                    "synthetic-suppressed-secret");
            assertThat(output.getBytes(StandardCharsets.UTF_8).length).isLessThan(64 * 1024);
        } finally {
            if (child.isAlive()) {
                child.destroyForcibly();
                assertThat(child.waitFor(10, TimeUnit.SECONDS)).isTrue();
            }
        }
    }

    /** Packaged-runtime entry point isolates the production backend from test logging configuration. */
    public static final class Probe {
        private Probe() {}

        /**
         * Exercises normal and initialization failure destinations with synthetic credential text.
         *
         * @param args unused
         * @throws ReflectiveOperationException if the packaged connection diagnostic cannot be invoked
         */
        public static void main(String[] args) throws ReflectiveOperationException {
            List<String> panel = new ArrayList<>();
            List<String> burp = new ArrayList<>();
            Logger.initialize((Logging) Proxy.newProxyInstance(Logging.class.getClassLoader(),
                    new Class<?>[] {Logging.class}, (proxy, method, values) -> {
                        if (method.getName().equals("logToError")) burp.add(String.valueOf(values[0]));
                        return null;
                    }));
            Logger.registerListener((level, message) -> panel.add(message));
            IllegalStateException top = new IllegalStateException("Authorization: Bearer synthetic-top-secret");
            IllegalArgumentException cause = new IllegalArgumentException("token=synthetic-cause-secret");
            top.initCause(cause);
            cause.initCause(top);
            // Exercise the other cause traversal in this timeout-isolated process; a cyclic
            // diagnostic must not hang the test worker or a future connection-test worker.
            var rootMessage = ai.anomalousvectors.tools.burp.utils.search.SearchConnectionTester.class
                    .getDeclaredMethod("rootMessage", Throwable.class);
            rootMessage.setAccessible(true);
            String rootDetail = (String) rootMessage.invoke(null, top);
            if (rootDetail.contains("synthetic-top-secret") || !rootDetail.contains("***")) {
                throw new AssertionError("Unredacted cyclic connection diagnostic");
            }
            top.addSuppressed(new IllegalStateException("X-Api-Key: synthetic-suppressed-secret\n" + "x".repeat(20_000)));
            StackTraceElement[] frames = new StackTraceElement[40];
            java.util.Arrays.fill(frames, new StackTraceElement(
                    DiagnosticThrowableConverterTest.class.getName(), "fixture", "Fixture.java", 1));
            top.setStackTrace(frames);
            Logger.logError("[Fixture] runtime failure", top);
            Logger.logErrorPanelAndBurp("[Fixture] initialization failure", "Fixture initialization failure", top);
            // Library throwables still pass through the distributable's console converter.
            org.slf4j.LoggerFactory.getLogger("fixture.library").error("library failure", top);
            var backend = (ch.qos.logback.classic.LoggerContext) org.slf4j.LoggerFactory.getILoggerFactory();
            var appender = backend.getLogger("ROOT").getAppender("CONSOLE");
            if (appender instanceof ch.qos.logback.core.OutputStreamAppender<?> output
                    && output.getEncoder() instanceof ch.qos.logback.classic.encoder.PatternLayoutEncoder encoder) {
                encoder.stop();
                encoder.setPattern("%msg%n%ex");
                encoder.start();
            } else {
                throw new AssertionError("Missing packaged console encoder");
            }
            Logger.logError("[Fixture] custom backend pattern", top);
            if (panel.size() != 3 || burp.size() != 1) {
                throw new AssertionError("Incorrect destination event counts");
            }
            for (String message : List.of(panel.get(0), panel.get(1), panel.get(2), burp.get(0))) {
                if (message.contains("synthetic-top-secret") || !message.contains("***")) {
                    throw new AssertionError("Unredacted destination detail");
                }
            }
            Logger.resetState();
            System.out.println("throwable-policy passed");
        }
    }
}

package com.github.auties00.parley.harness.watchdog;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.harness.watchdog.lock.LockOrder;
import com.github.auties00.parley.harness.watchdog.lock.LockOrderAgent;
import com.github.auties00.parley.net.MemoryDatagramPath;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Tests of the hang watchdog itself: the deadlock detectors, the lock-order checker and the timeout path, each
/// against deadlocks and inversions made on purpose in a JVM of their own ([WatchdogProbe]), where the expected
/// findings are known by construction; and, in this JVM, that the checker is installed and sees Parley's locks.
@DisplayName("Hang watchdog harness")
@Timeout(120)
class WatchdogHarnessTest {
    /// {@return the `RESULT` lines of [WatchdogProbe] run in `mode`, by name, in order}
    private static Map<String, List<String>> probe(String mode) throws Exception {
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var classPath = new ArrayList<String>();
        classPath.add(System.getProperty("java.class.path"));
        // the JUnit launcher, which surefire puts on the fork's class path for itself
        var launcher = Class.forName("org.junit.platform.launcher.core.LauncherFactory");
        classPath.add(Path.of(launcher.getProtectionDomain().getCodeSource().getLocation().toURI()).toString());
        var basedir = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target",
                "watchdog-probe");
        // the probe runs its own launcher over fixtures that are not tests of the build, so it keeps no accounting
        var command = List.of(java, "-Djdk.attach.allowAttachSelf=true", "-XX:+EnableDynamicAgentLoading",
                "-Dparley.test.accounting=off",
                "-Dbasedir=" + basedir, "-cp", String.join(File.pathSeparator, classPath),
                WatchdogProbe.class.getName(), mode);
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the probe did not exit");
        assertEquals(0, process.exitValue(), output);
        var results = new HashMap<String, List<String>>();
        for (var line : output.lines().toList()) {
            if (line.startsWith("RESULT ")) {
                var equals = line.indexOf('=');
                results.computeIfAbsent(line.substring(7, equals), _ -> new ArrayList<>())
                        .add(line.substring(equals + 1));
            }
        }
        assertFalse(results.isEmpty(), output);
        return results;
    }

    private static String only(Map<String, List<String>> results, String name) {
        var values = results.get(name);
        assertTrue(values != null && values.size() == 1, name + ": " + values);
        return values.getFirst();
    }

    @Nested
    @DisplayName("deadlock detection")
    class Deadlocks {
        @Test
        @DisplayName("finds deadlocks of virtual and platform threads on locks and monitors, each once, and no wait that is none")
        void found() throws Exception {
            var results = probe("deadlocks");
            assertEquals("4", only(results, "cyclesFirstScan"));
            assertEquals("4", only(results, "cyclesSecondScan"));
            assertEquals("4", only(results, "deadlocks"));
            assertEquals(Set.of("virtual-lock-a+virtual-lock-b dump=true", "virtual-monitor+platform-monitor dump=true",
                    "platform-c+platform-d dump=true", "platform-e+platform-f dump=true"),
                    new TreeSet<>(results.get("deadlock")));
            assertEquals("null", only(results, "scanFailure"));
        }

        @Test
        @DisplayName("reads a cycle through a monitor and a lock owner from a dump, and none through timed waits")
        void waitGraph() {
            var json = """
                    {"threadDump": {"threadContainers": [{"container": "<root>", "threads": [
                      {"tid": "10", "name": "a", "state": "BLOCKED", "blockedOn": "java.lang.Object@1",
                       "monitorsOwned": [{"depth": 0, "locks": ["java.lang.Object@2"]}], "stack": ["A.run(A.java:1)"]},
                      {"tid": "11", "name": "b", "virtual": true, "state": "WAITING",
                       "parkBlocker": {"object": "java.util.concurrent.locks.ReentrantLock$NonfairSync@3", "owner": "12"},
                       "stack": []},
                      {"tid": "12", "name": "c", "state": "BLOCKED", "blockedOn": "java.lang.Object@2",
                       "monitorsOwned": [{"depth": 1, "locks": ["java.lang.Object@1"]}], "stack": []},
                      {"tid": "13", "name": "d", "state": "TIMED_WAITING",
                       "parkBlocker": {"object": "java.util.concurrent.locks.ReentrantLock$NonfairSync@4", "owner": "14"},
                       "stack": []},
                      {"tid": "14", "name": "e", "state": "WAITING",
                       "parkBlocker": {"object": "java.util.concurrent.locks.ReentrantLock$NonfairSync@5", "owner": "13"},
                       "stack": []}
                    ]}]}}
                    """;
            var cycles = WaitGraph.parse(json).cycles();
            assertEquals(1, cycles.size(), "a timed wait waits for no thread forever");
            assertEquals("threads [10, 12]", cycles.getFirst().key());
        }
    }

    @Nested
    @DisplayName("lock-order checker")
    class Order {
        @Test
        @DisplayName("finds every inversion of monitors, locks, synchronized methods and three locks, and nothing else")
        void inversions() throws Exception {
            var results = probe("lockorder");
            assertEquals("1", only(results, "monitors"));
            assertEquals("1", only(results, "locks"));
            assertEquals("1", only(results, "mixed"));
            assertEquals("1", only(results, "threeLocks"));
            assertEquals("1", only(results, "synchronizedMethods"));
            assertEquals("1", only(results, "staticSynchronized"));
            assertEquals("0", only(results, "tryLock"), "a tryLock cannot block, so it orders nothing");
            assertEquals("0", only(results, "consistent"));
            assertEquals("0", only(results, "reentrant"));
            assertEquals("0", only(results, "heldAfterThrow"), "a synchronized method that threw left its monitor held");
            assertEquals("0", only(results, "heldAfterAll"));
            assertEquals("true", only(results, "descriptionNamesSite"));
            assertTrue(Long.parseLong(only(results, "allocatedBytesFor100000")) < 1024,
                    "the checker allocates on a known lock order: " + only(results, "allocatedBytesFor100000"));
        }

        @Test
        @DisplayName("is installed in this JVM and sees the locks Parley's own classes take")
        void installed() throws Exception {
            var status = LockOrderAgent.install();
            assumeTrue(status.enabled(), "the lock-order checker is turned off with -Dparley.lockorder=false");
            assertNull(status.failure());
            assertTrue(LockOrderAgent.classesRewritten() > 0, "no class of Parley was rewritten");
            assertTrue(LockOrderAgent.sitesRewritten() > 0, "no lock site of Parley was rewritten");
            assertEquals(List.of(), LockOrderAgent.failures());
            var before = LockOrder.acquisitions();
            var path = MemoryDatagramPath.pair("watchdog");
            var transport = DtlsTransport.over(path[0], DtlsConfig.of(DtlsCertificate.generateEcdsa()));
            transport.statistics();
            transport.close();
            assertTrue(LockOrder.acquisitions() > before, "a DTLS transport took no lock the checker saw");
            assertEquals(0, LockOrder.held(), "the test thread is counted as holding a lock");
        }
    }

    @Nested
    @DisplayName("timeouts")
    class Timeouts {
        @Test
        @DisplayName("a test deadlocked past its budget fails from another thread with a dump and the deadlock, and the run goes on")
        void separateThread() throws Exception {
            var results = probe("timeout");
            assertEquals(Set.of("hangs() FAILED", "runsAfterTheHang() SUCCESSFUL"), Set.copyOf(results.get("test")));
            assertEquals("hangs() " + TimeoutException.class.getName(), only(results, "thrown"));
            assertEquals(Set.of("hangs() HangReport dumpExists=true deadlock=false",
                    "hangs() AssertionError dumpExists=false deadlock=true"), Set.copyOf(results.get("suppressed")));
            assertTrue(Long.parseLong(only(results, "seconds")) < 30);
        }

        @ParameterizedTest(name = "{0}")
        @CsvSource({"5 m, PT5M", "300, PT5M", "2s, PT2S", "90 S, PT1M30S", "1 h, PT1H", "250 ms, PT0.25S"})
        @DisplayName("reads a budget as JUnit's configuration writes one")
        void budgets(String text, String expected) {
            assertEquals(Duration.parse(expected), WatchdogExtension.parse(text));
        }

        @Test
        @DisplayName("the watchdog thread runs and its dump scan works in this JVM")
        void watchdogRuns() throws Exception {
            var watchdog = HangWatchdog.instance();
            assertTrue(watchdog.isAlive());
            watchdog.scanNow();
            assertTrue(watchdog.scans() > 0);
            assertNull(watchdog.scanFailure());
        }
    }
}

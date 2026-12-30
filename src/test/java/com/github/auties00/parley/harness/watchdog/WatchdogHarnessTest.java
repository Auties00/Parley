package com.github.auties00.parley.harness.watchdog;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.event.EventSource;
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
import java.util.concurrent.CountDownLatch;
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
        return probe(mode, 0);
    }

    /// {@return the `RESULT` lines of [WatchdogProbe] run in `mode` with `options`, which must exit with `exit`}
    private static Map<String, List<String>> probe(String mode, int exit, String... options) throws Exception {
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var classPath = new ArrayList<String>();
        classPath.add(System.getProperty("java.class.path"));
        // the JUnit launcher, which surefire puts on the fork's class path for itself
        var launcher = Class.forName("org.junit.platform.launcher.core.LauncherFactory");
        classPath.add(Path.of(launcher.getProtectionDomain().getCodeSource().getLocation().toURI()).toString());
        var basedir = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target",
                "watchdog-probe");
        // the probe runs its own launcher over fixtures that are not tests of the build, so it keeps no accounting
        var command = new ArrayList<>(List.of(java, "-Djdk.attach.allowAttachSelf=true",
                "-XX:+EnableDynamicAgentLoading", "-Dparley.test.accounting=off", "-Dbasedir=" + basedir));
        command.addAll(List.of(options));
        command.addAll(List.of("-cp", String.join(File.pathSeparator, classPath), WatchdogProbe.class.getName(), mode));
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), "the probe did not exit");
        assertEquals(exit, process.exitValue(), output);
        var results = new HashMap<String, List<String>>();
        for (var line : output.lines().toList()) {
            if (line.startsWith("[parley-hang-watchdog] ")) {
                results.computeIfAbsent("watchdog", _ -> new ArrayList<>()).add(line);
            } else if (line.startsWith("RESULT ")) {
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
            assertEquals("1", only(results, "subclass"), "an inversion through a subclass of ReentrantLock");
            assertEquals("1", only(results, "writeLocks"), "an inversion through ReentrantReadWriteLock's write locks");
            assertEquals("1", only(results, "lockInterface"), "an inversion through an interface that extends Lock");
            assertEquals("0", only(results, "subclassThenPlain"));
            assertEquals("1", only(results, "threeLocks"));
            assertEquals("1", only(results, "synchronizedMethods"));
            assertEquals("1", only(results, "staticSynchronized"));
            assertEquals("0", only(results, "tryLock"), "a tryLock cannot block, so it orders nothing");
            assertEquals("0", only(results, "consistent"));
            assertEquals("0", only(results, "reentrant"));
            assertEquals("1", only(results, "waitUnderLock"), "a wait without a limit under a lock, reported once");
            assertEquals("0", only(results, "waitUnlocked"));
            assertEquals("0", only(results, "conditionUnderItsLock"), "a condition releases its own lock");
            assertEquals("1", only(results, "conditionUnderTwoLocks"));
            assertEquals("1", only(results, "listenerUnderLock"), "a listener the README lets block, under a lock");
            assertEquals("0", only(results, "listenerOutsideLock"));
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

        @Test
        @DisplayName("a fork hung outside any test is dumped, then halted before surefire's deadline")
        void forkDeadline() throws Exception {
            var started = System.nanoTime();
            var results = probe("forkdeadline", HangWatchdog.FORK_DEADLINE_EXIT,
                    "-Dparley.watchdog.forkDeadlineSeconds=6", "-Dparley.watchdog.forkDeadlineMarginSeconds=4",
                    "-Dparley.watchdog.forkHaltMarginSeconds=2");
            assertEquals("true", only(results, "started"));
            var lines = results.get("watchdog");
            assertTrue(lines != null && lines.size() == 2, String.valueOf(lines));
            assertTrue(lines.get(0).contains("the fork nears its timeout; thread dump: "), lines.get(0));
            var dump = lines.get(0).substring(lines.get(0).indexOf("thread dump: ") + 13).trim();
            assertTrue(new File(dump).isFile(), dump);
            assertTrue(lines.get(1).contains("halting the JVM with status " + HangWatchdog.FORK_DEADLINE_EXIT),
                    lines.get(1));
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(30));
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

        @Test
        @DisplayName("a dynamic test's dump label names its class, factory and positions")
        void dynamicLabel() {
            assertEquals("CostLimitsTest-sdp()-1-12", WatchdogExtension.labelOf(
                    "[engine:junit-jupiter]/[class:com.github.auties00.parley.harness.cost.CostLimitsTest]"
                            + "/[test-factory:sdp()]/[dynamic-container:#1]/[dynamic-test:#12]"));
            assertEquals("WatchdogHarnessTest-Timeouts-budgets(String, String)-3", WatchdogExtension.labelOf(
                    "[engine:junit-jupiter]/[class:com.github.auties00.parley.harness.watchdog.WatchdogHarnessTest]"
                            + "/[nested-class:Timeouts]/[test-template:budgets(String, String)]"
                            + "/[test-template-invocation:#3]"));
        }
    }

    @Nested
    @DisplayName("stranded threads")
    class Stranded {
        @Test
        @DisplayName("a thread left parked in Parley is found, one parked in test code or winding down is not")
        void found() throws Exception {
            var mark = StrandedThreads.mark();
            var source = new EventSource<String>();
            var stranded = source.open();
            var parked = Thread.ofVirtual().name("stranded-in-parley").start(() -> {
                try {
                    stranded.next();
                } catch (InterruptedException | RuntimeException _) {
                }
            });
            var latch = new CountDownLatch(1);
            var inTest = Thread.ofVirtual().name("parked-in-test").start(() -> {
                try {
                    latch.await();
                } catch (InterruptedException _) {
                }
            });
            var windingDown = source.open();
            var ending = Thread.ofVirtual().name("winding-down").start(() -> {
                try {
                    windingDown.next();
                } catch (InterruptedException | RuntimeException _) {
                }
            });
            awaitWaiting(parked);
            awaitWaiting(inTest);
            awaitWaiting(ending);
            // the third ends inside the grace, as a thread does after a close()
            Thread.ofVirtual().start(() -> {
                try {
                    Thread.sleep(StrandedThreads.GRACE_MILLIS / 3);
                } catch (InterruptedException _) {
                }
                windingDown.close();
            });
            try {
                var found = StrandedThreads.since(mark);
                assertEquals(List.of("stranded-in-parley"), found.stream().map(thread -> thread.thread().name())
                        .toList(), found.toString());
                assertTrue(found.getFirst().frame().contains("parley.event.EventStream"), found.getFirst().frame());
                assertEquals(List.of(), StrandedThreads.since(mark), "a stranded thread is reported once");
            } finally {
                stranded.close();
                latch.countDown();
                parked.join(5000);
                inTest.join(5000);
                ending.join(5000);
            }
            assertFalse(parked.isAlive());
        }

        @Test
        @DisplayName("a thread left spinning in a Parley loop is found, though it never waits")
        void spinning() throws Exception {
            var mark = StrandedThreads.mark();
            var stop = new java.util.concurrent.atomic.AtomicBoolean();
            var scheduler = com.github.auties00.parley.net.Scheduler.ofThread(Thread.ofPlatform().name("spinning-in-parley")
                    .daemon().factory());
            var started = new CountDownLatch(1);
            scheduler.schedule(0, () -> {
                started.countDown();
                var sum = 0L;
                while (!stop.get()) {
                    sum += System.nanoTime();
                }
                if (sum == 42) {
                    System.out.print("");
                }
            });
            assertTrue(started.await(10, TimeUnit.SECONDS), "the task never ran");
            try {
                var found = StrandedThreads.since(mark);
                assertEquals(List.of("spinning-in-parley"), found.stream().map(thread -> thread.thread().name())
                        .toList(), found.toString());
                assertEquals("RUNNABLE", found.getFirst().thread().state());
            } finally {
                stop.set(true);
                scheduler.close();
            }
        }

        @Test
        @DisplayName("a thread that spends no processor time between the dumps is not busy")
        void idleIsNotBusy() {
            var thread = new WaitGraph.DumpedThread("100", "idle", false, "TIMED_WAITING", null, null,
                    List.of("com.github.auties00.parley.net.ThreadScheduler.run(ThreadScheduler.java:1)"));
            var stranded = new StrandedThreads.Stranded(thread, thread.stack().getFirst());
            assertEquals(List.of(), StrandedThreads.spinning(List.of(stranded), List.of(stranded),
                    java.util.Map.of("100", 0L), java.util.Map.of("100", 1_000L)));
            assertEquals(1, StrandedThreads.spinning(List.of(stranded), List.of(stranded), java.util.Map.of("100", 0L),
                    java.util.Map.of("100", StrandedThreads.GRACE_MILLIS * 1_000_000)).size());
            var virtual = new WaitGraph.DumpedThread("101", "vt", true, "RUNNABLE", null, null, thread.stack());
            var busy = new StrandedThreads.Stranded(virtual, virtual.stack().getFirst());
            assertEquals(1, StrandedThreads.spinning(List.of(busy), List.of(busy), java.util.Map.of(),
                    java.util.Map.of()).size());
            assertEquals(List.of(), StrandedThreads.spinning(List.of(), List.of(busy), java.util.Map.of(),
                    java.util.Map.of()), "a thread first seen in the second dump has not been busy for the grace");
        }

        @Test
        @DisplayName("frames of a JSON dump name their class with or without a module or loader")
        void frames() {
            assertEquals("com.github.auties00.parley.event.EventStream",
                    StrandedThreads.className("com.github.auties00.parley.event.EventStream.next(EventStream.java:240)"));
            assertEquals("jdk.internal.misc.Unsafe",
                    StrandedThreads.className("java.base/jdk.internal.misc.Unsafe.park(Native Method)"));
            assertEquals("com.github.auties00.parley.event.EventStream$1",
                    StrandedThreads.className("app//com.github.auties00.parley.event.EventStream$1.next(EventStream.java:1)"));
            assertTrue(StrandedThreads.isParleyMain("com.github.auties00.parley.event.EventStream"));
            assertFalse(StrandedThreads.isParleyMain(WatchdogHarnessTest.class.getName()), "a test class is no main class");
        }

        private static void awaitWaiting(Thread thread) throws InterruptedException {
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (thread.getState() != Thread.State.WAITING) {
                assertTrue(System.nanoTime() < deadline, thread + " never waited");
                Thread.sleep(10);
            }
        }
    }
}

package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.harness.trace.subjects.IcePairSubject;
import com.github.auties00.parley.ice.IceParameters;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The trace harness checked against answers known without Parley: a toy subject over a datagram pair, whose sends,
/// losses, copies and delays the tests count from the impairments they set, and whose planted rule (no datagram
/// arrives twice) fails exactly when the scenario duplicates one, so shrinking has a known smallest answer.
@DisplayName("trace harness")
@Timeout(value = 10, unit = TimeUnit.MINUTES)
class TraceHarnessTest {
    /// Side A sends numbered datagrams to side B; `toy.once` fails when B receives one twice. The lists record the
    /// last run, for the tests to read; each run clears them, so runs do not share state.
    static final class Toy implements TraceSubject {
        final List<String> received = new CopyOnWriteArrayList<>();
        final List<Thread> receivingThreads = new CopyOnWriteArrayList<>();
        final List<Thread> sendingThreads = new CopyOnWriteArrayList<>();
        final List<Boolean> deliveredInsideSend = new CopyOnWriteArrayList<>();
        volatile CountDownLatch hang;

        @Override
        public String name() {
            return "toy";
        }

        @Override
        public List<String> operations() {
            return List.of("send", "wait", "hang", "spin");
        }

        @Override
        public List<String> calmOperations() {
            return List.of("send", "wait");
        }

        @Override
        public Run start(TraceContext context) {
            // the lists show the tests the last run; a run starts from none
            received.clear();
            receivingThreads.clear();
            sendingThreads.clear();
            deliveredInsideSend.clear();
            var pair = context.pair();
            var inSend = new ThreadLocal<Boolean>();
            pair.b().setReceiver((packet, _) -> {
                received.add(StandardCharsets.UTF_8.decode(packet).toString());
                receivingThreads.add(Thread.currentThread());
                deliveredInsideSend.add(Boolean.TRUE.equals(inSend.get()));
            });
            return new Run() {
                private int sent;

                @Override
                public void apply(int operation, int argument) throws Exception {
                    switch (operation) {
                        case 0 -> {
                            inSend.set(true);
                            sendingThreads.add(Thread.currentThread());
                            pair.a().send(ByteBuffer.wrap(("d" + sent++).getBytes(StandardCharsets.UTF_8)));
                            inSend.set(false);
                        }
                        case 2 -> {
                            var latch = hang;
                            // an interrupt does not end the hang, as it would not end a thread stuck in a loop
                            while (latch != null) {
                                try {
                                    latch.await();
                                    break;
                                } catch (InterruptedException ignored) {
                                    // the watchdog's interrupt, which this hang outlives
                                }
                            }
                        }
                        case 3 -> {
                            // a timer that keeps rescheduling itself a microsecond ahead, as a broken retransmission
                            // or consent timer would
                            var scheduler = context.scheduler();
                            var spin = new Runnable[1];
                            spin[0] = () -> scheduler.schedule(1_000, spin[0]);
                            scheduler.schedule(1_000, spin[0]);
                        }
                        default -> {
                        }
                    }
                }

                @Override
                public void check() throws Exception {
                    context.settle();
                    var seen = new java.util.HashSet<String>();
                    for (var datagram : received) {
                        TraceViolation.require(seen.add(datagram), "toy.once", () -> datagram + " arrived twice");
                    }
                }

                @Override
                public void close() {
                }
            };
        }
    }

    private static Scenario scenario(long seed, Delivery delivery, Impairment forward, int sends, int advance) {
        var steps = new ArrayList<Scenario.Step>();
        for (var i = 0; i < sends; i++) {
            steps.add(new Scenario.Step(0, 0, advance));
        }
        return new Scenario(seed, delivery, forward, Impairment.NONE, steps);
    }

    @Nested
    @DisplayName("scenario forms")
    class Forms {
        @Test
        @DisplayName("bytes and text read back as the same scenario for 500 random scenarios")
        void roundTrips() {
            var subject = new Toy();
            // seed: a fixed sample of the scenario codec's forms; TraceFuzzTargets feeds it any bytes
            var random = new Random(7);
            for (var i = 0; i < 500; i++) {
                var scenario = Scenario.random(random, subject, 64);
                assertEquals(scenario, Scenario.decode(scenario.encode(), subject), "bytes of " + scenario);
                assertEquals(scenario, Scenario.parse(scenario.toText(subject), subject), "text of " + scenario);
                assertEquals(scenario, Scenario.decode(scenario.toText(subject).getBytes(StandardCharsets.UTF_8),
                        subject), "text given as fuzz bytes");
            }
        }

        @Test
        @DisplayName("any bytes are a scenario, the missing ones read as zero")
        void anyBytes() {
            var subject = new Toy();
            // seed: a fixed sample of the scenario codec's forms; TraceFuzzTargets feeds it any bytes
            var random = new Random(11);
            for (var i = 0; i < 2_000; i++) {
                var data = new byte[random.nextInt(400)];
                random.nextBytes(data);
                if (Scenario.isText(data)) {
                    continue;
                }
                var scenario = Scenario.decode(data, subject);
                assertTrue(scenario.steps().size() <= Scenario.MAX_STEPS);
            }
            var empty = Scenario.decode(new byte[0], subject);
            assertEquals(new Scenario(0, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE, List.of()), empty);
        }

        @Test
        @DisplayName("a calm scenario impairs neither direction and runs only calm operations")
        void calm() {
            var subject = new Toy();
            // seed: the harness's own unit test of calm scenarios: 200 fixed draws, not a campaign
            var random = new Random(17);
            var calm = List.of(subject.operations().indexOf("send"), subject.operations().indexOf("wait"));
            for (var i = 0; i < 200; i++) {
                var scenario = Scenario.random(random, subject, 64, true);
                assertEquals(Impairment.NONE, scenario.forward());
                assertEquals(Impairment.NONE, scenario.backward());
                for (var step : scenario.steps()) {
                    assertTrue(calm.contains(step.operation()), () -> "step " + step + " of " + scenario);
                }
            }
            var ice = new IcePairSubject();
            for (var i = 0; i < 200; i++) {
                for (var step : Scenario.random(random, ice, 12, true).steps()) {
                    var name = ice.operations().get(step.operation());
                    assertFalse(name.startsWith("outage"), () -> "a calm ICE scenario runs " + name);
                }
            }
        }

        @Test
        @DisplayName("every simpler candidate is lighter, so shrinking ends")
        void simplerIsLighter() {
            var subject = new Toy();
            // seed: a fixed sample of the scenario codec's forms; TraceFuzzTargets feeds it any bytes
            var random = new Random(13);
            for (var i = 0; i < 100; i++) {
                var scenario = Scenario.random(random, subject, 16);
                for (var candidate : scenario.simpler()) {
                    assertTrue(candidate.weight() < scenario.weight());
                }
            }
        }
    }

    @Nested
    @DisplayName("links")
    class Links {
        @Test
        @DisplayName("a path that impairs nothing delivers every datagram once, in order")
        void clean() throws Exception {
            var toy = new Toy();
            var result = TraceRunner.run(toy, scenario(1, Delivery.SCHEDULED, Impairment.NONE, 50, 10));
            assertTrue(result.passed(), () -> String.valueOf(result.failure()));
            var expected = new ArrayList<String>();
            for (var i = 0; i < 50; i++) {
                expected.add("d" + i);
            }
            assertEquals(expected, toy.received);
        }

        @Test
        @DisplayName("loss 1000 delivers nothing, and every datagram is lost in the log")
        void allLost() throws Exception {
            var toy = new Toy();
            var result = TraceRunner.run(toy, scenario(2, Delivery.SCHEDULED, new Impairment(1000, 0, 0, 0, 0, 0),
                    20, 10));
            assertTrue(result.passed());
            assertEquals(List.of(), toy.received);
            assertEquals(20, result.log().events().stream().filter(event -> event.kind().equals("lose")).count());
        }

        @Test
        @DisplayName("a loss of 248 per thousand loses a share of 4000 datagrams within four standard deviations")
        void lossRate() {
            var context = new TraceContext(scenario(3, Delivery.SCHEDULED, new Impairment(248, 0, 0, 0, 0, 0), 0, 0));
            var link = context.link("rate", Side.A, null);
            for (var i = 0; i < 4_000; i++) {
                link.transmit(new byte[]{1}, _ -> {
                });
            }
            var lost = link.lost();
            // binomial: mean 992, standard deviation sqrt(4000 * 0.248 * 0.752) = 27.3
            assertTrue(Math.abs(lost - 992) < 4 * 27.3, "lost " + lost + " of 4000 at 248 per thousand");
            context.close();
        }

        @Test
        @DisplayName("duplicate 1000 delivers every datagram twice and fails the planted rule")
        void duplicates() throws Exception {
            var toy = new Toy();
            var result = TraceRunner.run(toy, scenario(4, Delivery.SCHEDULED, new Impairment(0, 1000, 0, 0, 0, 0),
                    5, 10));
            assertEquals("toy.once", result.failure().orElseThrow().check());
            assertEquals(10, toy.received.size());
        }

        @Test
        @DisplayName("a datagram arrives exactly its delay after it was sent, on the virtual clock")
        void delay() throws Exception {
            var toy = new Toy();
            var result = TraceRunner.run(toy, scenario(5, Delivery.SCHEDULED, new Impairment(0, 0, 0, 0, 37, 0),
                    3, 100));
            assertTrue(result.passed());
            var sends = result.log().events().stream().filter(event -> event.kind().equals("send")).toList();
            var deliveries = result.log().events().stream().filter(event -> event.kind().equals("deliver")).toList();
            assertEquals(3, deliveries.size());
            for (var i = 0; i < 3; i++) {
                assertEquals(sends.get(i).nanos() + 37_000_000L, deliveries.get(i).nanos());
            }
        }

        @Test
        @DisplayName("a held datagram is overtaken by the ones sent after it")
        void reorder() throws Exception {
            var toy = new Toy();
            // with a reorder probability of 1000 both would be held alike, so a probability of 500 is what reorders; the
            // seed is one whose draws hold the first and not the second
            Scenario found = null;
            for (var seed = 0L; seed < 200 && found == null; seed++) {
                // two sends at the same instant, then time for the held one to arrive
                var candidate = new Scenario(seed, Delivery.SCHEDULED, new Impairment(0, 0, 500, 100, 0, 0),
                        Impairment.NONE, List.of(new Scenario.Step(0, 0, 0), new Scenario.Step(0, 0, 200)));
                var trial = new Toy();
                TraceRunner.run(trial, candidate);
                if (trial.received.equals(List.of("d1", "d0"))) {
                    found = candidate;
                }
            }
            assertTrue(found != null, "no seed of 200 held the first datagram and not the second");
            TraceRunner.run(toy, found);
            assertEquals(List.of("d1", "d0"), toy.received, "the same seed reorders again");
        }
    }

    @Nested
    @DisplayName("delivery modes")
    class Modes {
        @Test
        @DisplayName("inline delivers a datagram without delay inside the send, on the sending thread")
        void inline() throws Exception {
            var toy = new Toy();
            TraceRunner.run(toy, scenario(6, Delivery.INLINE, Impairment.NONE, 3, 10));
            assertEquals(List.of(true, true, true), toy.deliveredInsideSend);
            assertSame(toy.sendingThreads.getFirst(), toy.receivingThreads.getFirst());
        }

        @Test
        @DisplayName("scheduled delivers after the send returned, on the thread that moves the clock")
        void scheduled() throws Exception {
            var toy = new Toy();
            TraceRunner.run(toy, scenario(7, Delivery.SCHEDULED, Impairment.NONE, 3, 10));
            assertEquals(List.of(false, false, false), toy.deliveredInsideSend);
            assertSame(toy.sendingThreads.getFirst(), toy.receivingThreads.getFirst(),
                    "the trace's own thread both sends and moves the clock");
        }

        @Test
        @DisplayName("threaded delivers on the link's own thread")
        void threaded() throws Exception {
            var toy = new Toy();
            TraceRunner.run(toy, scenario(8, Delivery.THREADED, Impairment.NONE, 3, 10));
            assertEquals(3, toy.received.size());
            assertNotSame(toy.sendingThreads.getFirst(), toy.receivingThreads.getFirst());
            assertTrue(toy.receivingThreads.getFirst().getName().startsWith("trace-pair0.forward"));
        }
    }

    @Nested
    @DisplayName("shrinking and replay")
    class Shrinking {
        @Test
        @DisplayName("shrinks a duplicating scenario of 20 steps to one send over a path that only duplicates")
        void shrinks() throws Exception {
            var toy = new Toy();
            var noisy = new Impairment(200, 1000, 300, 400, 30, 20);
            var steps = new ArrayList<Scenario.Step>();
            for (var i = 0; i < 20; i++) {
                steps.add(new Scenario.Step(i % 2, i * 7 % 256, 50 + i));
            }
            var scenario = new Scenario(9, Delivery.THREADED, noisy, noisy, steps);
            var failure = TraceRunner.run(toy, scenario).failure().orElseThrow();
            assertEquals("toy.once", failure.check());
            var shrunk = TraceShrinker.shrink(new Toy(), scenario, failure, Duration.ofMinutes(5),
                    Duration.ofSeconds(30));
            assertTrue(shrunk.complete() && shrunk.reproduced(), () -> String.valueOf(shrunk));
            var plainest = shrunk.scenario();
            assertEquals(List.of(new Scenario.Step(0, 0, 0)), plainest.steps(), plainest.toText(toy));
            assertEquals(new Impairment(0, 1000, 0, 0, 0, 0), plainest.forward(), plainest.toText(toy));
            assertEquals(Impairment.NONE, plainest.backward());
            assertEquals(Delivery.SCHEDULED, plainest.delivery());
        }

        @Test
        @DisplayName("keeps every rule the failure broke: a known rule that fires early does not decide what is kept")
        void keepsEveryRule() throws Exception {
            // toy.first breaks on any send, toy.late only from the third: a shrink that matched the first rule alone
            // would end at one send, hiding toy.late
            var layered = new TraceSubject() {
                @Override
                public String name() {
                    return "layered";
                }

                @Override
                public List<String> operations() {
                    return List.of("send", "wait");
                }

                @Override
                public Run start(TraceContext context) {
                    return new Run() {
                        private int sends;

                        @Override
                        public void apply(int operation, int argument) {
                            if (operation == 0) {
                                sends++;
                            }
                        }

                        @Override
                        public void check() {
                            if (sends == 0) {
                                return;
                            }
                            var broken = sends >= 3 ? java.util.Set.of("toy.first", "toy.late")
                                    : java.util.Set.of("toy.first");
                            throw new TraceViolation("toy.first", sends + " sends", broken);
                        }

                        @Override
                        public void close() {
                        }
                    };
                }
            };
            var steps = new ArrayList<Scenario.Step>();
            for (var i = 0; i < 8; i++) {
                steps.add(new Scenario.Step(i % 4 == 3 ? 1 : 0, i * 5, 10 + i));
            }
            var scenario = new Scenario(4, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE, steps);
            var failure = TraceRunner.run(layered, scenario).failure().orElseThrow();
            assertEquals(java.util.Set.of("toy.first", "toy.late"), failure.broken());
            var shrunk = TraceShrinker.shrink(layered, scenario, failure, Duration.ofMinutes(2),
                    Duration.ofSeconds(30));
            assertTrue(shrunk.complete() && shrunk.reproduced(), () -> String.valueOf(shrunk));
            assertEquals(java.util.Set.of("toy.first", "toy.late"), shrunk.failure().broken());
            assertEquals(List.of(new Scenario.Step(0, 0, 0), new Scenario.Step(0, 0, 0), new Scenario.Step(0, 0, 0)),
                    shrunk.scenario().steps(), shrunk.scenario().toText(layered));
        }

        @Test
        @DisplayName("a written trace file reads back as its scenario and fails again in the same way")
        void writesAndReplays() throws Exception {
            var toy = new Toy();
            var scenario = scenario(10, Delivery.SCHEDULED, new Impairment(0, 1000, 0, 0, 0, 0), 1, 0);
            var result = TraceRunner.run(toy, scenario);
            var failure = result.failure().orElseThrow();
            var file = TraceFiles.write(toy, scenario, failure, result.log(), List.of("from a test"));
            var text = Files.readString(file);
            assertEquals("toy", TraceFiles.subjectName(text));
            assertEquals(scenario, Scenario.parse(text, toy));
            assertEquals("toy.once", TraceRunner.run(new Toy(), Scenario.parse(text, toy)).failure()
                    .orElseThrow().check());
            assertTrue(Files.isRegularFile(file.resolveSibling(file.getFileName().toString()
                    .replace(".trace", ".log"))));
        }

        @Test
        @DisplayName("two runs of a scheduled scenario log the same events, and another seed does not")
        void deterministic() throws Exception {
            var lossy = new Impairment(300, 200, 300, 60, 20, 15);
            var first = TraceRunner.run(new Toy(), scenario(11, Delivery.SCHEDULED, lossy, 40, 5));
            var second = TraceRunner.run(new Toy(), scenario(11, Delivery.SCHEDULED, lossy, 40, 5));
            var other = TraceRunner.run(new Toy(), scenario(12, Delivery.SCHEDULED, lossy, 40, 5));
            assertEquals(first.log().digest(), second.log().digest());
            assertNotEquals(first.log().digest(), other.log().digest());
        }
    }

    @Nested
    @DisplayName("watchdog")
    class Watchdog {
        @Test
        @DisplayName("a run past its budget fails as a hang with a thread dump, from the caller's thread")
        void hang() throws Exception {
            var toy = new Toy();
            toy.hang = new CountDownLatch(1);
            try {
                var scenario = new Scenario(13, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE,
                        List.of(new Scenario.Step(2, 0, 0)));
                var result = TraceRunner.run(toy, scenario, Duration.ofSeconds(2));
                var failure = result.failure().orElseThrow();
                assertEquals("watchdog.hang", failure.check());
                assertTrue(failure.message().contains("thread dump"), failure.message());
            } finally {
                toy.hang.countDown();
            }
        }

        @Test
        @DisplayName("a timer that keeps rescheduling itself fails as a runaway in virtual time, not as a hang")
        void runaway() throws Exception {
            var toy = new Toy();
            var scenario = new Scenario(15, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE,
                    List.of(new Scenario.Step(3, 0, 60_000)));
            var started = System.nanoTime();
            var result = TraceRunner.run(toy, scenario, Duration.ofSeconds(60));
            var failure = result.failure().orElseThrow();
            assertEquals("trace.runaway", failure.check(), failure::toString);
            // the budget of a 60 s move is 310,000 due times, a microsecond apart: 0.31 s of virtual time after the
            // step began, far from the 60 s it asked for
            assertTrue(result.virtualNanos() < Duration.ofSeconds(10).toNanos(), () -> "stopped at "
                    + result.virtualNanos() + " ns");
            assertTrue(System.nanoTime() - started < Duration.ofSeconds(30).toNanos(), "ended well within the budget");
        }

        @Test
        @DisplayName("while the most hung runs are alive, a run fails at once as left behind, and runs again after")
        void leftBehind() throws Exception {
            awaitNoneLeftBehind();
            // runs other classes of this JVM left behind (a deadlock never ends) count toward the cap too
            var foreign = TraceRunner.leftBehind().size();
            assertTrue(foreign < TraceRunner.MAX_LEFT_BEHIND, () -> "the cap is already reached by "
                    + TraceRunner.leftBehind());
            var latch = new CountDownLatch(1);
            try {
                var hang = new Scenario(16, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE,
                        List.of(new Scenario.Step(2, 0, 0)));
                for (var i = foreign; i < TraceRunner.MAX_LEFT_BEHIND; i++) {
                    var toy = new Toy();
                    toy.hang = latch;
                    assertEquals("watchdog.hang", TraceRunner.run(toy, hang, Duration.ofMillis(300)).failure()
                            .orElseThrow().check());
                }
                assertEquals(TraceRunner.MAX_LEFT_BEHIND, TraceRunner.leftBehind().size());
                assertEquals(TraceRunner.MAX_LEFT_BEHIND - foreign, ownLeftBehind().size());
                var started = System.nanoTime();
                var refused = TraceRunner.run(new Toy(), hang, Duration.ofSeconds(60));
                assertEquals("watchdog.left-behind", refused.failure().orElseThrow().check());
                assertTrue(System.nanoTime() - started < Duration.ofSeconds(5).toNanos(), "refused without running");
                var shrunk = TraceShrinker.shrink(new Toy(), hang, refused.failure().orElseThrow(),
                        Duration.ofSeconds(60), Duration.ofSeconds(60));
                assertEquals(0, shrunk.runs(), "a watchdog failure is not run again to shrink it");
            } finally {
                latch.countDown();
            }
            awaitNoneLeftBehind();
            var clean = TraceRunner.run(new Toy(), scenario(17, Delivery.SCHEDULED, Impairment.NONE, 2, 10));
            assertTrue(clean.passed(), () -> String.valueOf(clean.failure()));
        }

        /// Waits until the hung runs of this class's tests, released, have ended.
        private static void awaitNoneLeftBehind() throws InterruptedException {
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (!ownLeftBehind().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(List.of(), ownLeftBehind(), "the released hung runs ended");
        }

        /// {@return the left-behind runs of this class's toy subject, whose threads are named after it}
        private static List<String> ownLeftBehind() {
            return TraceRunner.leftBehind().stream().filter(name -> name.startsWith("trace-toy-")).toList();
        }

        @Test
        @DisplayName("a receiver that throws fails the trace")
        void receiverThrows() throws Exception {
            var subject = new TraceSubject() {
                @Override
                public String name() {
                    return "thrower";
                }

                @Override
                public List<String> operations() {
                    return List.of("send");
                }

                @Override
                public Run start(TraceContext context) {
                    var pair = context.pair();
                    pair.b().setReceiver((_, _) -> {
                        throw new IllegalStateException("planted");
                    });
                    return new Run() {
                        @Override
                        public void apply(int operation, int argument) throws Exception {
                            pair.a().send(ByteBuffer.wrap(new byte[]{1}));
                        }

                        @Override
                        public void check() {
                        }

                        @Override
                        public void close() {
                        }
                    };
                }
            };
            var result = TraceRunner.run(subject, new Scenario(14, Delivery.SCHEDULED, Impairment.NONE,
                    Impairment.NONE, List.of(new Scenario.Step(0, 0, 1))));
            assertEquals("trace.receiver-threw", result.failure().orElseThrow().check());
        }
    }

    @Nested
    @DisplayName("seeded randomness")
    class Randomness {
        @Test
        @DisplayName("is installed, and rewrote every random call site of the classes it saw")
        void installed() {
            var status = TraceRandom.status();
            assertTrue(status.installed(), () -> String.valueOf(status));
            assertEquals(List.of(), TraceRandomAgent.unrewritten());
        }

        @Test
        @DisplayName("rewrites every random call site of every main class, and every rewritten class verifies")
        void everySite() throws Exception {
            var root = java.nio.file.Path.of(com.github.auties00.parley.peer.PeerConnection.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI());
            var planned = new ArrayList<String>();
            var rewritten = new ArrayList<String>();
            var unrewritten = new ArrayList<String>();
            var errors = new ArrayList<String>();
            try (var files = Files.walk(root)) {
                for (var file : files.filter(path -> path.toString().endsWith(".class")).toList()) {
                    var bytes = Files.readAllBytes(file);
                    planned.addAll(TraceRandomTransformer.sites(bytes));
                    var result = TraceRandomTransformer.instrument(bytes, getClass().getClassLoader(), rewritten,
                            unrewritten);
                    if (result != null) {
                        java.lang.classfile.ClassFile.of().verify(result).forEach(error -> errors.add(file + ": "
                                + error.getMessage()));
                    }
                }
            }
            assertEquals(List.of(), unrewritten);
            assertEquals(List.of(), errors);
            assertEquals(planned, rewritten);
            // the sources the trace harness relies on: the consent jitter, the tie-breaker, the STUN transaction ids
            for (var site : List.of("com.github.auties00.parley.ice.IceAgent.", "com.github.auties00.parley.stun"
                    + ".StunTransactionId.generators#")) {
                assertTrue(rewritten.stream().anyMatch(name -> name.startsWith(site)), site + " in " + rewritten);
            }
        }

        @Test
        @DisplayName("gives a static SecureRandom of Parley the same draws under the same seed, and real ones outside")
        void parleyCredentials() {
            assertTrue(TraceRandom.install());
            IceParameters first;
            IceParameters second;
            IceParameters other;
            try (var _ = TraceRandom.enter(42)) {
                first = IceParameters.generate();
            }
            try (var _ = TraceRandom.enter(42)) {
                second = IceParameters.generate();
            }
            try (var _ = TraceRandom.enter(43)) {
                other = IceParameters.generate();
            }
            assertEquals(first, second);
            assertNotEquals(first, other);
            assertNotEquals(IceParameters.generate(), IceParameters.generate(), "outside a trace the draws are real");
        }

        @Test
        @DisplayName("reaches the threads a trace creates")
        void inherited() throws Exception {
            long inside;
            long again;
            try (var _ = TraceRandom.enter(5)) {
                var value = new long[1];
                var thread = Thread.ofPlatform().start(() -> value[0] = TraceRandom.current("site").nextLong());
                thread.join();
                inside = value[0];
            }
            try (var _ = TraceRandom.enter(5)) {
                again = TraceRandom.current("site").nextLong();
            }
            assertEquals(inside, again);
        }

        @Test
        @DisplayName("two runs of a scheduled ICE scenario over a lossy path log the same events")
        void iceReplays() throws Exception {
            var lossy = new Impairment(200, 40, 100, 80, 20, 10);
            var steps = List.of(new Scenario.Step(1, 50, 300), new Scenario.Step(2, 60, 2_000),
                    new Scenario.Step(0, 0, 10_000));
            var scenario = new Scenario(0x1CE5L, Delivery.SCHEDULED, lossy, lossy, steps);
            var first = TraceRunner.run(new IcePairSubject(), scenario);
            var second = TraceRunner.run(new IcePairSubject(), scenario);
            assertTrue(first.seeded() && first.unsettled() == 0, () -> "seeded " + first.seeded() + ", unsettled "
                    + first.unsettled());
            assertFalse(first.log().events().isEmpty());
            assertEquals(first.log().toString(), second.log().toString());
        }
    }
}

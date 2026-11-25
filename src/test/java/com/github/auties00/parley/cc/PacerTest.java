package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.PacketSink;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Drives the pacer with a simulated clock through its process step, so rates and wake-up times are exact; one
/// test runs its real thread.
@DisplayName("Pacer")
class PacerTest {
    private static final long MS = 1_000_000L;

    private record Sent(long atNanos, int size, Priority priority, boolean probe) {
    }

    private final FakeClock clock = new FakeClock(0);
    private final List<Sent> sent = new ArrayList<>();

    private PacketSink sink(Priority priority) {
        return packet -> sent.add(new Sent(clock.nanos(), packet.remaining(), priority, Pacer.PROBE.isBound()));
    }

    /// Sends one padding packet of `size` bytes, as a session's padding source would.
    private int pad(int size) throws IOException {
        sink(Priority.PADDING).send(ByteBuffer.allocate(size));
        return size;
    }

    private void run(Pacer pacer, long untilNanos) {
        while (clock.nanos() <= untilNanos) {
            var next = pacer.process(clock.nanos());
            clock.set(Math.max(clock.nanos() + 1, Math.min(next, untilNanos + 1)));
        }
    }

    private Pacer pacer(long rateBps) {
        return new Pacer(clock, rateBps, Duration.ofSeconds(2).toNanos(), false, null, _ -> {
        });
    }

    @Test
    @DisplayName("releases packets at the pacing rate")
    void rate() {
        var pacer = pacer(800_000);
        for (var index = 0; index < 100; index++) {
            pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        }
        run(pacer, 1_000 * MS);
        assertEquals(100, sent.size());
        // The burst allowance (20 ms at 800 kbit/s, two packets) lets the first two leave together; from then on
        // one 8,000-bit packet leaves every 10 ms
        var last = sent.getLast().atNanos();
        assertEquals(980 * MS, last, 2 * MS, "the 98 packets after the first burst span 980 ms");
        assertEquals(sent.get(1).atNanos(), sent.get(0).atNanos());
        assertEquals(0, pacer.queuedPackets());
        assertEquals(100_000, pacer.sentBytes());
    }

    @Test
    @DisplayName("keeps its rate when every wake-up comes 1.5 ms late, waking once per burst")
    void lateWakeUps() {
        var pacer = pacer(20_000_000);
        var wakeUps = 0;
        // Keeps about 200 packets queued for two seconds, like a 20 Mbit/s video sender
        while (clock.nanos() < 2_000 * MS) {
            while (pacer.queuedPackets() < 200) {
                pacer.schedule(ByteBuffer.allocate(1200), Priority.VIDEO, 1, sink(Priority.VIDEO));
            }
            var next = pacer.process(clock.nanos());
            wakeUps++;
            clock.set(Math.max(clock.nanos() + 1, next) + 1_500_000);
        }
        var bits = (long) sent.size() * 1200 * 8;
        var achieved = bits * 1e9 / clock.nanos();
        assertTrue(achieved >= 19_000_000, "achieved " + (long) achieved + " bit/s of 20 Mbit/s");
        assertTrue(wakeUps < sent.size() / 10, wakeUps + " wake-ups for " + sent.size() + " packets");
    }

    @Test
    @DisplayName("sends higher priorities first and audio without waiting for the budget")
    void priorities() {
        var pacer = pacer(80_000);
        pacer.schedule(ByteBuffer.allocate(1000), Priority.PADDING, 1, sink(Priority.PADDING));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.FEC, 1, sink(Priority.FEC));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.RETRANSMISSION, 1, sink(Priority.RETRANSMISSION));
        pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, sink(Priority.AUDIO));
        pacer.process(0);
        assertEquals(List.of(Priority.AUDIO), sent.stream().map(Sent::priority).toList(),
                "the audio packet leaves at once and its bytes count against the budget");
        pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, sink(Priority.AUDIO));
        pacer.process(MS);
        assertEquals(List.of(Priority.AUDIO, Priority.AUDIO), sent.stream().map(Sent::priority).toList(),
                "audio is not held back by the debt");
        run(pacer, 2_000 * MS);
        // FEC shares the video level, so the two leave in the order they were scheduled
        assertEquals(List.of(Priority.AUDIO, Priority.AUDIO, Priority.RETRANSMISSION, Priority.FEC, Priority.VIDEO,
                Priority.PADDING), sent.stream().map(Sent::priority).toList());
    }

    @Test
    @DisplayName("keeps FEC in order with the video of the same stream")
    void fecWithVideo() {
        var pacer = pacer(80_000);
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.FEC, 1, sink(Priority.FEC));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        run(pacer, 2_000 * MS);
        assertEquals(List.of(Priority.VIDEO, Priority.FEC, Priority.VIDEO), sent.stream().map(Sent::priority).toList());
    }

    @Test
    @DisplayName("paces audio too when configured to")
    void pacedAudio() {
        var pacer = new Pacer(clock, 80_000, Duration.ofSeconds(2).toNanos(), true, null, _ -> {
        });
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        pacer.schedule(ByteBuffer.allocate(100), Priority.VIDEO, 1, sink(Priority.VIDEO));
        pacer.process(0);
        pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, sink(Priority.AUDIO));
        pacer.process(MS);
        assertEquals(1, sent.size());
        run(pacer, 200 * MS);
        assertEquals(Priority.AUDIO, sent.get(1).priority());
    }

    @Test
    @DisplayName("does not starve video under a retransmission flood above the pacing rate")
    void retransmissionFlood() {
        var pacer = new Pacer(clock, 400_000, Duration.ofMillis(500).toNanos(), false, null, _ -> {
        });
        // 100 retransmissions of 1,000 bytes per second, twice the pacing rate, and one video packet per 10 ms
        for (var tick = 0; tick < 300; tick++) {
            if (tick % 10 == 0) {
                for (var index = 0; index < 10; index++) {
                    pacer.schedule(ByteBuffer.allocate(1000), Priority.RETRANSMISSION, 1,
                            sink(Priority.RETRANSMISSION));
                }
            }
            pacer.schedule(ByteBuffer.allocate(500), Priority.VIDEO, 1, sink(Priority.VIDEO));
            run(pacer, clock.nanos() + 10 * MS);
        }
        run(pacer, clock.nanos() + 3_000 * MS);
        var video = sent.stream().filter(packet -> packet.priority() == Priority.VIDEO).count();
        assertEquals(600, sent.size() + pacer.droppedPackets(), "every packet is sent or counted as dropped");
        assertTrue(video >= 150, "video sent: " + video);
        assertEquals(0, pacer.queuedPackets());
    }

    @Test
    @DisplayName("raises its rate so no packet waits longer than the queue time bound")
    void queueTimeLimit() {
        var pacer = new Pacer(clock, 100_000, Duration.ofMillis(500).toNanos(), false, null, _ -> {
        });
        for (var index = 0; index < 100; index++) {
            pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        }
        run(pacer, 3_000 * MS);
        assertEquals(100, sent.size());
        assertTrue(sent.getLast().atNanos() <= 520 * MS, "drained by " + sent.getLast().atNanos() / MS + " ms");
    }

    @Test
    @DisplayName("sends probe clusters at their rate, filling with padding when the queue is empty")
    void probes() {
        var pacer = pacer(300_000);
        var padding = new ArrayList<Integer>();
        pacer.setPaddingSource((bytes, probe) -> {
            padding.add(bytes);
            return pad(Math.min(bytes, 500));
        });
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        var cluster = ProbeCluster.of(0, 4_000_000, 0);
        pacer.addProbe(cluster);
        run(pacer, 100 * MS);
        var probes = sent.stream().filter(Sent::probe).toList();
        assertTrue(probes.size() >= cluster.minPackets(), "probe packets: " + probes.size());
        assertEquals(Priority.VIDEO, probes.getFirst().priority(), "queued media goes first");
        var bytes = probes.stream().mapToInt(Sent::size).sum();
        assertTrue(bytes >= cluster.minBytes());
        var span = probes.getLast().atNanos() - probes.getFirst().atNanos();
        var rate = (bytes - probes.getLast().size()) * 8e9 / span;
        assertEquals(4_000_000, rate, 600_000, "probe sent at its rate");
        assertTrue(!padding.isEmpty());
    }

    @Test
    @DisplayName("drops a probe it cannot fill")
    void unfillableProbe() {
        var pacer = pacer(300_000);
        pacer.addProbe(ProbeCluster.of(0, 4_000_000, 0));
        run(pacer, 100 * MS);
        assertTrue(sent.isEmpty());
        pacer.setPaddingSource((_, _) -> 0);
        pacer.addProbe(ProbeCluster.of(1, 4_000_000, 0));
        run(pacer, 200 * MS);
        assertTrue(sent.isEmpty());
    }

    @Test
    @DisplayName("goes on with a probe on media scheduled while the padding source refused")
    void probeRefusedForQueuedMedia() {
        var pacer = pacer(300_000);
        var calls = new int[1];
        pacer.setPaddingSource((bytes, probe) -> {
            if (calls[0]++ == 0) {
                // A frame scheduled after the pacer chose padding: the session refuses padding behind it
                pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
                return 0;
            }
            return pad(Math.min(bytes, 500));
        });
        var cluster = ProbeCluster.of(0, 4_000_000, 0);
        pacer.addProbe(cluster);
        run(pacer, 100 * MS);
        var probes = sent.stream().filter(Sent::probe).toList();
        assertTrue(probes.size() >= cluster.minPackets(), "probe packets: " + probes.size());
        assertEquals(Priority.VIDEO, probes.getFirst().priority(), "the media scheduled meanwhile probes first");
    }

    @Test
    @DisplayName("keeps up the padding rate once media flowed")
    void paddingRate() {
        var pacer = pacer(1_000_000);
        pacer.setPaddingSource((bytes, probe) -> pad(bytes));
        pacer.setPaddingRate(400_000);
        run(pacer, 100 * MS);
        assertTrue(sent.isEmpty(), "no padding before the first media packet");
        pacer.schedule(ByteBuffer.allocate(100), Priority.VIDEO, 1, sink(Priority.VIDEO));
        run(pacer, 1_100 * MS);
        var paddingBytes = sent.stream().filter(packet -> packet.priority() == Priority.PADDING).mapToInt(Sent::size).sum();
        assertEquals(50_000, paddingBytes, 3_000, "400 kbit/s of padding over one second");
    }

    @Test
    @DisplayName("counts packets whose sink fails and drops what is queued at close")
    void failuresAndClose() {
        var pacer = pacer(1_000_000);
        pacer.schedule(ByteBuffer.allocate(100), Priority.VIDEO, 1, _ -> {
            throw new IOException("unreachable");
        });
        pacer.process(0);
        assertEquals(1, pacer.failedPackets());
        for (var index = 0; index < 10; index++) {
            pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        }
        assertEquals(10_000, pacer.queuedBytes());
        clock.advanceMillis(50);
        assertEquals(Duration.ofMillis(50), pacer.queueDelay());
        pacer.close();
        assertEquals(0, pacer.queuedPackets());
        assertEquals(Long.MAX_VALUE, pacer.process(clock.nanos()));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        assertEquals(0, pacer.queuedPackets());
    }

    @Test
    @DisplayName("finishes the probe cluster under way when the congestion window fills, and starts the next one "
            + "only once the window reopens")
    void probeThroughFullWindow() {
        var pacer = pacer(300_000);
        var clusters = new ArrayList<Integer>();
        var bytes = new long[1];
        pacer.setPaddingSource((size, _) -> {
            clusters.add(Pacer.PROBE.isBound() ? Pacer.PROBE.get().id() : -1);
            bytes[0] += size;
            return pad(size);
        });
        var first = ProbeCluster.of(0, 900_000, 0);
        pacer.addProbe(first);
        pacer.addProbe(ProbeCluster.of(1, 1_800_000, 0));
        pacer.process(0);
        assertEquals(List.of(0), clusters, "the first cluster started");
        pacer.setCongested(true, 10_000 * MS);
        run(pacer, 100 * MS);
        assertTrue(clusters.stream().allMatch(id -> id == 0), "no other cluster starts in a full window: " + clusters);
        assertTrue(clusters.size() >= first.minPackets() && bytes[0] >= first.minBytes(),
                "the cluster under way is finished: " + clusters.size() + " packets, " + bytes[0] + " bytes");
        assertTrue(sent.getLast().atNanos() <= 30 * MS, "at its own rate: " + sent.getLast().atNanos());
        pacer.setCongested(false, 0);
        run(pacer, 200 * MS);
        assertTrue(clusters.contains(1), "the next cluster starts once the window reopens: " + clusters);
    }

    @Test
    @DisplayName("asks for no wake-up once it is application-limited with nothing queued and no debt, and for a "
            + "timed one while time still changes its state")
    void idleWakeUp() {
        var pacer = pacer(800_000);
        // the application-limited region starts once 80% of the 500 ms budget is unspent
        for (var millis = 0; millis < 750; millis += 250) {
            clock.set(millis * MS);
            assertEquals((millis + 250) * MS, pacer.process(clock.nanos()), "at " + millis + " ms");
        }
        clock.set(750 * MS);
        assertEquals(Long.MAX_VALUE, pacer.process(clock.nanos()));
        pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, sink(Priority.VIDEO));
        assertEquals(1_000 * MS, pacer.process(clock.nanos()), "the packet left a debt that drains with time");
        assertEquals(1, sent.size());
        clock.set(1_000 * MS);
        assertEquals(Long.MAX_VALUE, pacer.process(clock.nanos()));
        pacer.setPaddingRate(100_000);
        pacer.setPaddingSource((bytes, _) -> pad(bytes));
        var padding = pacer.process(clock.nanos());
        assertTrue(padding < Long.MAX_VALUE, "padding is due at its rate");
        clock.set(padding);
        pacer.process(clock.nanos());
        assertEquals(2, sent.size());
    }

    @Test
    @Timeout(10)
    @DisplayName("runs on its own thread from the thread factory")
    void thread() throws Exception {
        var pacer = new Pacer(System::nanoTime, 8_000_000, Duration.ofSeconds(2).toNanos(), false,
                Thread.ofVirtual().name("test-pacer-", 0).factory(), _ -> {
        });
        try {
            var latch = new CountDownLatch(50);
            var threads = new ArrayList<String>();
            for (var index = 0; index < 50; index++) {
                pacer.schedule(ByteBuffer.allocate(1000), Priority.VIDEO, 1, _ -> {
                    threads.add(Thread.currentThread().getName());
                    latch.countDown();
                });
            }
            assertTrue(latch.await(5, TimeUnit.SECONDS));
            assertTrue(threads.stream().allMatch(name -> name.startsWith("test-pacer-")), threads.toString());
        } finally {
            pacer.close();
        }
    }
}

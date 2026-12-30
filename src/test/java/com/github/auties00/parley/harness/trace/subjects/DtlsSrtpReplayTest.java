package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.trace.Delivery;
import com.github.auties00.parley.harness.trace.Impairment;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.TraceLog;
import com.github.auties00.parley.harness.trace.TraceRunner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Two runs of one lossy, duplicating, reordering scenario of [DtlsSrtpSubject] make the same events at the same
/// virtual times, so a saved trace of the subject replays: the settle waits for the handshake threads, and the
/// links decide the same fate for the same datagrams. Datagram contents are left out of the comparison, since key
/// shares and signatures the JDK draws without Parley's random source differ between runs; their lengths are kept.
@DisplayName("trace harness: a DTLS and SRTP trace replays")
class DtlsSrtpReplayTest {
    @Test
    @DisplayName("logs the same events at the same virtual times in two runs of a lossy scenario")
    void sameEvents() throws Exception {
        var subject = new DtlsSrtpSubject();
        var operations = subject.operations();
        var lossy = new Impairment(100, 20, 100, 40, 20, 10);
        var steps = List.of(new Scenario.Step(operations.indexOf("data-a"), 40, 50),
                new Scenario.Step(operations.indexOf("rtp-b"), 31, 20),
                new Scenario.Step(operations.indexOf("data-b"), 9, 50),
                new Scenario.Step(operations.indexOf("rtp-a"), 3, 20),
                new Scenario.Step(operations.indexOf("migrate"), 2, 100),
                new Scenario.Step(operations.indexOf("data-a"), 1, 100),
                new Scenario.Step(operations.indexOf("rtp-a"), 5, 1_000));
        var scenario = new Scenario(0xD715_0042L, Delivery.SCHEDULED, lossy, lossy, steps);
        var first = TraceRunner.run(subject, scenario);
        var second = TraceRunner.run(subject, scenario);
        assertTrue(first.passed(), () -> "first run: " + first.failure());
        assertTrue(second.passed(), () -> "second run: " + second.failure());
        assertTrue(first.replayable() && second.replayable(), "a settle gave up waiting");
        assertEquals(shape(first.log()), shape(second.log()));
    }

    /// {@return the events with each datagram's CRC removed}
    private static List<String> shape(TraceLog log) {
        return log.events().stream().map(event -> event.nanos() + " " + event.kind() + " "
                + event.detail().replaceAll(" crc=[0-9a-f]{8}", "")).toList();
    }
}

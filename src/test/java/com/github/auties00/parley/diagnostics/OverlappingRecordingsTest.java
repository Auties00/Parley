package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.jfr.Diagnostics;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A periodic event counts what happened since the previous period of the recording that reads it (README,
/// "Diagnostics"): starting a second recording must not discard the counts the first one has not reported yet.
@DisplayName("periodic diagnostics events with two recordings")
class OverlappingRecordingsTest {
    /// A component with the counters `parley.SrtpErrors` reads.
    static final class Counters {
        final AtomicLong failures = new AtomicLong();

        static void read(Counters owner, long[] counters) {
            counters[0] = owner.failures.get();
        }
    }

    @Test
    @DisplayName("a recording still reports the failures of its current period after another recording starts")
    void secondRecordingKeepsFirstRecordingsCounts() throws Exception {
        var owner = new Counters();
        var context = LogContext.EMPTY.withConnection("pc-second-recording").withComponent("srtp");
        List<RecordedEvent> events = new CopyOnWriteArrayList<>();
        try (var registration = Diagnostics.srtpErrors(owner, context, Counters::read);
             var first = new RecordingStream()) {
            first.setReuse(false);
            first.enable("parley.SrtpErrors").withPeriod(Duration.ofSeconds(2));
            first.onEvent("parley.SrtpErrors", event -> {
                if ("pc-second-recording".equals(event.getString("connection"))) {
                    events.add(event);
                }
            });
            first.startAsync();
            // well inside the first two-second period of the first recording
            Thread.sleep(400);
            owner.failures.addAndGet(7);
            try (var second = new Recording()) {
                second.enable("jdk.CPULoad").withPeriod(Duration.ofSeconds(10));
                second.start();
                Thread.sleep(4500);
            }
            assertEquals(7, events.stream().mapToLong(event -> event.getLong("authenticationFailures")).sum(),
                    "failures counted by the first recording: " + events);
        }
    }
}

package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.jfr.Diagnostics;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The periodic events' bookkeeping: what a period counts, and what registrations keep alive.
@DisplayName("diagnostics events")
class DiagnosticsTest {
    /// A component with one counter of each kind `parley.SrtpErrors` reads.
    static final class Counters {
        final AtomicLong failures = new AtomicLong();

        static void read(Counters owner, long[] counters) {
            counters[0] = owner.failures.get();
        }
    }

    @Test
    @DisplayName("counts only what happened after the recording started, once per period, until closed")
    void periods() throws Exception {
        var owner = new Counters();
        var context = LogContext.EMPTY.withConnection("pc-test").withComponent("srtp");
        try (var registration = Diagnostics.srtpErrors(owner, context, Counters::read)) {
            owner.failures.addAndGet(5);
            try (var jfr = JfrCapture.of("parley.SrtpErrors")) {
                owner.failures.addAndGet(2);
                var event = jfr.await("parley.SrtpErrors", recorded -> "pc-test".equals(recorded.getString(
                        "connection")));
                assertEquals(2, event.getLong("authenticationFailures"));
                owner.failures.incrementAndGet();
                jfr.await("parley.SrtpErrors", recorded -> "pc-test".equals(recorded.getString("connection"))
                        && recorded.getLong("authenticationFailures") == 1);
                registration.close();
                owner.failures.addAndGet(100);
                Thread.sleep(500);
                assertTrue(jfr.events("parley.SrtpErrors").stream()
                        .filter(recorded -> "pc-test".equals(recorded.getString("connection")))
                        .noneMatch(recorded -> recorded.getLong("authenticationFailures") >= 100));
                assertEquals(3, jfr.events("parley.SrtpErrors").stream()
                        .filter(recorded -> "pc-test".equals(recorded.getString("connection")))
                        .mapToLong(recorded -> recorded.getLong("authenticationFailures")).sum());
            }
        }
    }
}

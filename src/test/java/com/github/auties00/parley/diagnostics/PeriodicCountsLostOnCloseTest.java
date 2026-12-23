package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.jfr.Diagnostics;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that closing a periodic registration reports the counts its component gathered since the last period.
@DisplayName("Periodic diagnostics on close")
class PeriodicCountsLostOnCloseTest {
    @Test
    @DisplayName("reports the counts gathered since the last period when the registration closes")
    void countsBeforeCloseReported() throws Exception {
        var failures = new AtomicLong();
        var context = LogContext.EMPTY.withConnection("pc-close-loss").withComponent("srtp");
        var registration = Diagnostics.srtpErrors(failures, context,
                (owner, counters) -> counters[0] = owner.get());
        try (var jfr = JfrCapture.of("parley.SrtpErrors")) {
            failures.incrementAndGet();
            jfr.await("parley.SrtpErrors", recorded -> "pc-close-loss".equals(recorded.getString("connection")));
            // a transport refuses 40 packets and is closed within the same period
            failures.addAndGet(40);
            registration.close();
            jfr.await("parley.SrtpErrors", recorded -> "pc-close-loss".equals(recorded.getString("connection"))
                    && recorded.getLong("authenticationFailures") == 40);
            var total = jfr.events("parley.SrtpErrors").stream()
                    .filter(recorded -> "pc-close-loss".equals(recorded.getString("connection")))
                    .mapToLong(recorded -> recorded.getLong("authenticationFailures"))
                    .sum();
            assertEquals(41, total);
        }
    }
}

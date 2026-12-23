package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.jfr.Diagnostics;
import jdk.jfr.consumer.RecordingStream;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

/// Run in a fresh JVM by [LateFirstRegistrationCountsLostTest]: starts a recording of `parley.SrtpErrors`, then
/// registers the first periodic source of the process, as the first transport of an application started under
/// `-XX:StartFlightRecording` does, counts 5 failures at once and prints the total the recording reported.
public final class LateFirstRegistrationProbe {
    private LateFirstRegistrationProbe() {
    }

    public static void main(String[] args) throws Exception {
        var total = new AtomicLong();
        try (var stream = new RecordingStream()) {
            stream.enable("parley.SrtpErrors").withPeriod(Duration.ofSeconds(1));
            stream.onEvent("parley.SrtpErrors", event -> total.addAndGet(event.getLong("authenticationFailures")));
            stream.startAsync();
            Thread.sleep(500);
            var failures = new AtomicLong();
            var registration = Diagnostics.srtpErrors(failures,
                    LogContext.EMPTY.withConnection("pc-late").withComponent("srtp"),
                    (owner, counters) -> counters[0] = owner.get());
            failures.addAndGet(5);
            Thread.sleep(3500);
            System.out.println("reported " + total.get() + " of 5");
            registration.close();
        }
    }
}

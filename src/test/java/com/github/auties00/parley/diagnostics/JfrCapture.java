package com.github.auties00.parley.diagnostics;

import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;
import jdk.jfr.consumer.RecordingStream;

import java.io.IOException;
import java.nio.file.Files;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeoutException;
import java.util.function.Predicate;

/// Records Parley's JFR events in process with a [RecordingStream], the periodic ones every 100 ms, and waits for
/// the ones a test expects.
public final class JfrCapture implements AutoCloseable {
    /// The periodic events, which take the short period.
    private static final Set<String> PERIODIC = Set.of("parley.SrtpErrors", "parley.RtcpFeedback",
            "parley.AudioPlayout", "parley.VideoAssembly");

    /// Every Parley event.
    public static final List<String> ALL = List.of("parley.PeerConnectionState", "parley.IceTransportState",
            "parley.IceCandidatePairState", "parley.IceSelectedPair", "parley.IceConsentExpired",
            "parley.TurnAllocation", "parley.DtlsHandshake", "parley.SrtpErrors", "parley.RtcpFeedback",
            "parley.CongestionEstimate", "parley.AudioPlayout", "parley.VideoAssembly", "parley.SctpAssociation",
            "parley.SctpAssociationError", "parley.DataChannel");

    private final RecordingStream stream;
    private final List<RecordedEvent> events = new CopyOnWriteArrayList<>();
    private final Object monitor = new Object();

    private JfrCapture(List<String> names) {
        stream = new RecordingStream();
        stream.setReuse(false);
        for (var name : names) {
            var settings = stream.enable(name).withoutThreshold();
            if (PERIODIC.contains(name)) {
                settings.withPeriod(Duration.ofMillis(100));
            }
        }
        stream.onEvent(event -> {
            events.add(event);
            synchronized (monitor) {
                monitor.notifyAll();
            }
        });
        stream.startAsync();
    }

    /// {@return a capture of `names`, recording from now on}
    public static JfrCapture of(String... names) {
        return new JfrCapture(List.of(names));
    }

    /// {@return a capture of every Parley event, recording from now on}
    public static JfrCapture all() {
        return new JfrCapture(ALL);
    }

    /// {@return the first event named `name` that matches `predicate`, waiting up to 20 seconds for it}
    public RecordedEvent await(String name, Predicate<RecordedEvent> predicate)
            throws InterruptedException, TimeoutException {
        var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
        synchronized (monitor) {
            while (true) {
                for (var event : events) {
                    if (event.getEventType().getName().equals(name) && predicate.test(event)) {
                        return event;
                    }
                }
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    throw new TimeoutException("no matching " + name + "; recorded " + events(name));
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
        }
    }

    /// {@return the events named `name` recorded so far}
    public List<RecordedEvent> events(String name) {
        return events.stream().filter(event -> event.getEventType().getName().equals(name)).toList();
    }

    /// {@return the events named `name` recorded so far, read back from a dump of the recording}
    ///
    /// On JDK 26 a streamed event can show a string longer than 16 characters as `null` when the recorder pooled
    /// it in an earlier flush, while a dump of the same recording holds it, so a test checks such fields here.
    public List<RecordedEvent> dumped(String name) throws IOException {
        var file = Files.createTempFile("parley-", ".jfr");
        try {
            stream.dump(file);
            return RecordingFile.readAllEvents(file).stream()
                    .filter(event -> event.getEventType().getName().equals(name)).toList();
        } finally {
            Files.deleteIfExists(file);
        }
    }

    @Override
    public void close() {
        stream.close();
    }
}

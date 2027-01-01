package com.github.auties00.parley.harness.trace;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/// The events of one trace, in the order they happened, each stamped with the trace's virtual clock: every datagram
/// a link sent, lost, duplicated and delivered, every step, and what the subject notes.
///
/// Two runs of one scenario that make the same decisions in the same order have the same log, so [#digest()] is how a
/// replay shows it is exact. Events carry no thread names and no real time, which differ between runs.
public final class TraceLog {
    /// One event.
    ///
    /// @param nanos  the virtual time
    /// @param kind   what happened, such as `send`, `lose`, `deliver`, `step`
    /// @param detail the subject of the event: the link and datagram, the step, a note
    public record Event(long nanos, String kind, String detail) {
        @Override
        public String toString() {
            return String.format("%12.6f %-8s %s", nanos / 1e9, kind, detail);
        }
    }

    private final java.util.function.LongSupplier clock;
    private final List<Event> events = new ArrayList<>();

    /// Creates a log stamped by a clock.
    ///
    /// @param clock the virtual clock, in nanoseconds
    TraceLog(java.util.function.LongSupplier clock) {
        this.clock = clock;
    }

    /// Records an event at the current virtual time.
    ///
    /// @param kind   what happened
    /// @param detail the subject of the event
    public synchronized void record(String kind, String detail) {
        events.add(new Event(clock.getAsLong(), kind, detail));
    }

    /// {@return the events so far, in order}
    public synchronized List<Event> events() {
        return List.copyOf(events);
    }

    /// {@return the SHA-256 of the events, in hexadecimal}
    public synchronized String digest() {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            for (var event : events) {
                digest.update((event.nanos() + "\t" + event.kind() + "\t" + event.detail() + "\n")
                        .getBytes(StandardCharsets.UTF_8));
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the events as text, one per line}
    @Override
    public synchronized String toString() {
        var text = new StringBuilder();
        for (var event : events) {
            text.append(event).append('\n');
        }
        return text.toString();
    }
}

package com.github.auties00.parley.event;

import org.openjdk.jmh.annotations.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/// Publishing into an event source.
///
/// `publishRetained` publishes into a stream nobody reads while it holds only retained events, as the peer
/// connection's events do for the data channels a peer opens while the application reads none of them: each operation
/// publishes `events` retained events into a fresh source of the default capacity, every retention test taking a lock
/// as a data channel's state does. A search of the whole queue on every publication makes the time per event grow
/// with `events`; the amortized search keeps it flat.
///
/// `publish` publishes one event to `streams` open streams and takes it from each, as a remote track does for every
/// packet it receives in raw-packet mode, with escape analysis off so an object the publication allocates only to
/// walk the streams is counted: the only allocation left is the queue entry of each stream.
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RetainedEventsBenchmark {
    /// The events of one `publishRetained` operation.
    @State(Scope.Thread)
    public static class Retained {
        /// How many retained events each operation publishes.
        @Param({"2000", "8000"})
        public int events;

        /// The lock every retention test takes, standing for a data channel's.
        private final ReentrantLock channelLock = new ReentrantLock();
        /// The events, built once.
        private Integer[] values;

        @Setup
        public void setup() {
            values = new Integer[events];
            for (var index = 0; index < events; index++) {
                values[index] = index;
            }
        }

        /// {@return `true`, after taking the lock a data channel's state read takes}
        private boolean open(Integer event) {
            channelLock.lock();
            try {
                return event >= 0;
            } finally {
                channelLock.unlock();
            }
        }
    }

    /// A source with `streams` open streams, each drained after every publication.
    @State(Scope.Thread)
    public static class Streams {
        /// How many streams the source publishes to.
        @Param({"1"})
        public int streams;

        /// The source.
        private EventSource<Integer> source;
        /// Its open streams.
        private List<EventStream<Integer>> opened;
        /// The event every operation publishes, built once.
        private final Integer event = 7;

        @Setup
        public void setup() {
            source = new EventSource<>();
            opened = new ArrayList<>();
            for (var index = 0; index < streams; index++) {
                opened.add(source.open());
            }
        }

        @TearDown
        public void tearDown() {
            source.end();
        }
    }

    @Benchmark
    public int publishRetained(Retained state) {
        var source = new EventSource<Integer>(EventSource.DEFAULT_CAPACITY, EventSource.DEFAULT_CAPACITY,
                event -> Optional.empty(), state::open);
        for (var value : state.values) {
            source.publish(value);
        }
        return source.fewestRetained();
    }

    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public int publish(Streams state) throws InterruptedException {
        state.source.publish(state.event);
        var sum = 0;
        for (var index = 0; index < state.streams; index++) {
            sum += state.opened.get(index).next();
        }
        return sum;
    }
}

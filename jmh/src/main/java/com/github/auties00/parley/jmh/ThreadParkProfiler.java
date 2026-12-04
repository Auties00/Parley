package com.github.auties00.parley.jmh;

import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordingFile;
import org.openjdk.jmh.infra.BenchmarkParams;
import org.openjdk.jmh.infra.IterationParams;
import org.openjdk.jmh.profile.InternalProfiler;
import org.openjdk.jmh.results.AggregationPolicy;
import org.openjdk.jmh.results.IterationResult;
import org.openjdk.jmh.results.Result;
import org.openjdk.jmh.results.ScalarResult;
import org.openjdk.jmh.runner.IterationType;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Collection;
import java.util.List;

/// A JMH profiler that counts the threads parking during each measurement iteration, through the JFR `jdk.ThreadPark`
/// event with no duration threshold, and reports them per operation as `parks.per.op`: every hand-off of an operation
/// from one thread to another costs a park of the thread that waits for it, and the park of the carrier the woken
/// virtual thread ran on, so the figure counts the hand-offs on an operation's path.
///
/// The figure depends on how the threads interleave, not on the speed of the machine, so `check-parks.py` can gate it
/// on a shared runner. Use it with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler`.
public final class ThreadParkProfiler implements InternalProfiler {
    /// The recording of the current measurement iteration, or `null` during a warmup one.
    private Recording recording;

    @Override
    public String getDescription() {
        return "Threads parked per operation (JFR jdk.ThreadPark, no threshold)";
    }

    @Override
    public void beforeIteration(BenchmarkParams benchmarkParams, IterationParams iterationParams) {
        if (iterationParams.getType() != IterationType.MEASUREMENT) {
            return;
        }
        recording = new Recording();
        recording.enable("jdk.ThreadPark").withThreshold(Duration.ZERO).withoutStackTrace();
        recording.start();
    }

    @Override
    public Collection<? extends Result> afterIteration(BenchmarkParams benchmarkParams, IterationParams iterationParams,
                                                       IterationResult result) {
        var current = recording;
        if (current == null) {
            return List.of();
        }
        recording = null;
        current.stop();
        try {
            var file = Files.createTempFile("parley-parks", ".jfr");
            try {
                current.dump(file);
                var parks = 0L;
                try (var events = new RecordingFile(file)) {
                    while (events.hasMoreEvents()) {
                        if (events.readEvent().getEventType().getName().equals("jdk.ThreadPark")) {
                            parks++;
                        }
                    }
                }
                var operations = Math.max(1, result.getMetadata().getAllOps());
                return List.of(new ScalarResult("parks.per.op", (double) parks / operations, "parks/op",
                        AggregationPolicy.AVG));
            } finally {
                Files.deleteIfExists(file);
            }
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        } finally {
            current.close();
        }
    }
}

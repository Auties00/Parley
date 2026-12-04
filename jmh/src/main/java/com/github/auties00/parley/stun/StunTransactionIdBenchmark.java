package com.github.auties00.parley.stun;

import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/// Draws the random transaction id every STUN request and TURN Send indication carries, from one thread and from
/// eight at once: the time per id should stay flat as threads are added, since the ids of the whole process must not
/// be drawn under one lock.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class StunTransactionIdBenchmark {
    /// Draws one id on one thread.
    @Benchmark
    @Threads(1)
    public StunTransactionId oneThread() {
        return StunTransactionId.random();
    }

    /// Draws one id on each of eight threads.
    @Benchmark
    @Threads(8)
    public StunTransactionId eightThreads() {
        return StunTransactionId.random();
    }
}

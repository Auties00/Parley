package com.github.auties00.parley.cc;

import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/// The wake-ups of the threads of connections that neither send nor receive media: 32 started pacers and 32 each of
/// the RFC 8888, transport-wide and REMB feedback generators, on platform threads, left alone for 10 ms per
/// operation.
///
/// Run with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler`: an idle thread waits without a deadline, so
/// it parks once and the parks per operation stay near zero, where a thread polling on a timer parks at every
/// period (a pacer polling four times a second alone costs more than a park per operation here).
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@Warmup(iterations = 2, time = 1)
@Measurement(iterations = 3, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class IdleWakeUpBenchmark {
    /// The idle instances of each kind.
    private static final int INSTANCES = 32;

    private final List<AutoCloseable> idle = new ArrayList<>();

    /// Starts the threads and gives each pacer the 750 ms after which it is application-limited.
    @Setup
    public void setup() throws InterruptedException {
        ThreadFactory factory = Thread.ofPlatform().daemon().factory();
        for (var index = 0; index < INSTANCES; index++) {
            idle.add(new Pacer(System::nanoTime, 300_000, 2_000_000_000L, false, factory, _ -> {
            }));
            var ccfb = CongestionControlFeedbackGenerator.create(1, System::nanoTime, InstantSource.system(), _ -> {
            }, Duration.ofMillis(100));
            ccfb.start(factory);
            idle.add(ccfb);
            var twcc = TransportFeedbackGenerator.create(1, System::nanoTime, _ -> {
            });
            twcc.start(factory);
            idle.add(twcc);
            var remb = RembGenerator.create(1, System::nanoTime, _ -> {
            });
            remb.start(factory);
            idle.add(remb);
        }
        Thread.sleep(1_500);
    }

    @TearDown
    public void tearDown() throws Exception {
        for (var instance : idle) {
            instance.close();
        }
    }

    /// Leaves the idle threads alone for 10 ms.
    @Benchmark
    public void idle() throws InterruptedException {
        Thread.sleep(10);
    }
}

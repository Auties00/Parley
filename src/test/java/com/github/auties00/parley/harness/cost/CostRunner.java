package com.github.auties00.parley.harness.cost;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.IntStream;

/// Runs a [CostWorkload] inside the [CountingLoader] and writes what each step cost at each size: the work the counter
/// saw, the bytes the measuring thread allocated and the JDK work of the library's calls ([JdkWork]). Every size runs twice and the second run is measured, so class
/// initialization, lambda linkage and lazily built tables fall in the first.
///
/// The report is plain text, one fact per line, because it crosses from the counting loader to the test's own:
///
/// ```text
/// UNITS <size> <units>
/// STEP <step> <size> <work> <allocated bytes> <jdk work>
/// METHOD <step> <size> <ticks> <method>
/// JDKMETHOD <step> <size> <jdk work> <method>
/// ```
public final class CostRunner {
    /// The methods listed per step and size, the busiest first.
    private static final int TOP_METHODS = 12;

    private CostRunner() {
        throw new AssertionError();
    }

    /// {@return the report of `workload` at `sizes`}
    ///
    /// @param workload the binary name of the [CostWorkload]
    /// @param sizes    the sizes, in increasing order
    /// @param methods  the names of the instrumented methods, by id
    public static String run(String workload, int[] sizes, List<String> methods) throws Exception {
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        if (!threads.isThreadAllocatedMemorySupported() || !threads.isThreadAllocatedMemoryEnabled()) {
            throw new IllegalStateException("the JVM does not count the bytes a thread allocates");
        }
        var instance = (CostWorkload) Class.forName(workload, true, CostRunner.class.getClassLoader())
                .getConstructor().newInstance();
        var overhead = Long.MAX_VALUE;
        for (var index = 0; index < 20; index++) {
            var before = threads.getCurrentThreadAllocatedBytes();
            overhead = Math.min(overhead, threads.getCurrentThreadAllocatedBytes() - before);
        }
        var report = new StringBuilder();
        for (var size : sizes) {
            var warm = instance.prepare(size);
            for (var step : warm.steps()) {
                step.action().run();
            }
            warm.close().run();
            var run = instance.prepare(size);
            report.append("UNITS ").append(size).append(' ').append(run.units()).append('\n');
            for (var step : run.steps()) {
                WorkCounter.start(methods.size());
                var before = threads.getCurrentThreadAllocatedBytes();
                step.action().run();
                var after = threads.getCurrentThreadAllocatedBytes();
                var ticks = WorkCounter.stop();
                var jdk = WorkCounter.jdkWork();
                var bulk = WorkCounter.bulkWork();
                var work = 0L;
                for (var count : ticks) {
                    work += count;
                }
                var jdkWork = 0L;
                for (var count : jdk) {
                    jdkWork += count;
                }
                var bulkWork = 0L;
                for (var count : bulk) {
                    bulkWork += count;
                }
                var allocated = Math.max(0, after - before - overhead);
                report.append("STEP ").append(step.name()).append(' ').append(size).append(' ').append(work)
                        .append(' ').append(allocated).append(' ').append(jdkWork).append(' ').append(bulkWork)
                        .append('\n');
                for (var id : busiest(ticks)) {
                    report.append("METHOD ").append(step.name()).append(' ').append(size).append(' ')
                            .append(ticks[id]).append(' ').append(methods.get(id)).append('\n');
                }
                for (var id : busiest(jdk)) {
                    report.append("JDKMETHOD ").append(step.name()).append(' ').append(size).append(' ')
                            .append(jdk[id]).append(' ').append(methods.get(id)).append('\n');
                }
                for (var id : busiest(bulk)) {
                    report.append("BULKMETHOD ").append(step.name()).append(' ').append(size).append(' ')
                            .append(bulk[id]).append(' ').append(methods.get(id)).append('\n');
                }
            }
            run.close().run();
        }
        return report.toString();
    }

    /// {@return the ids of the methods with the most ticks, at most [#TOP_METHODS], none with zero}
    private static List<Integer> busiest(long[] ticks) {
        return new ArrayList<>(IntStream.range(0, ticks.length).filter(id -> ticks[id] > 0).boxed()
                .sorted(Comparator.comparingLong((Integer id) -> ticks[id]).reversed())
                .limit(TOP_METHODS).toList());
    }
}

package com.github.auties00.parley.event;

import com.github.auties00.parley.harness.cost.CostWorkload;

import java.time.Duration;
import java.util.List;

/// The cost workloads of an event stream: `size` events published to a stream nobody reads yet, then read. Past the
/// stream's bound of 1,024 undelivered events the oldest are dropped, so publishing costs the same per event however
/// many are queued, and reading costs what is kept.
public final class EventCostWorkloads {
    private EventCostWorkloads() {
        throw new AssertionError();
    }

    /// `size` events queued on one stream, then drained.
    public static final class Queued implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return queued(size, 0);
        }
    }

    /// `size` events published to a stream already holding the 1,024 it keeps, unmeasured, so every measured
    /// event drops the oldest; then the 1,024 kept are drained.
    public static final class Saturated implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return queued(size, 1024);
        }
    }

    /// {@return the steps that publish `size` events to a stream that already holds `before`, then drain it}
    private static CostWorkload.Run queued(int size, int before) {
        var source = new EventSource<Integer>();
        var stream = source.open();
        for (var index = 0; index < before; index++) {
            source.publish(-1 - index);
        }
        return new CostWorkload.Run(size, List.of(
                new CostWorkload.Step("publish", () -> {
                    for (var index = 0; index < size; index++) {
                        source.publish(index);
                    }
                }),
                new CostWorkload.Step("drain", () -> {
                    while (stream.next(Duration.ZERO).isPresent()) {
                        Thread.onSpinWait();
                    }
                })), stream::close);
    }
}

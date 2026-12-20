package com.github.auties00.parley.net;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/// A [ParleyRuntime] whose factory of each role counts the threads it creates, and names them by role.
public final class CountingRuntime {
    private final Map<ParleyThreadRole, AtomicInteger> counts = new EnumMap<>(ParleyThreadRole.class);
    private final ParleyRuntime runtime;

    public CountingRuntime() {
        this(ParleyRuntime.builder());
    }

    public CountingRuntime(ParleyRuntime.Builder builder) {
        for (var role : ParleyThreadRole.values()) {
            var count = new AtomicInteger();
            counts.put(role, count);
            var delegate = Thread.ofVirtual().name("counted-" + role.nameHint(), 0).factory();
            builder.threads(role, task -> {
                count.incrementAndGet();
                return delegate.newThread(task);
            });
        }
        this.runtime = builder.build();
    }

    public ParleyRuntime runtime() {
        return runtime;
    }

    public int count(ParleyThreadRole role) {
        return counts.get(role).get();
    }

    /// {@return the counts of every role, a snapshot}
    public Map<ParleyThreadRole, Integer> snapshot() {
        var snapshot = new EnumMap<ParleyThreadRole, Integer>(ParleyThreadRole.class);
        counts.forEach((role, count) -> snapshot.put(role, count.get()));
        return snapshot;
    }

    /// {@return the threads of each role created since `before`, roles without any left out}
    public Map<ParleyThreadRole, Integer> since(Map<ParleyThreadRole, Integer> before) {
        var delta = new EnumMap<ParleyThreadRole, Integer>(ParleyThreadRole.class);
        counts.forEach((role, count) -> {
            var created = count.get() - before.get(role);
            if (created != 0) {
                delta.put(role, created);
            }
        });
        return delta;
    }
}

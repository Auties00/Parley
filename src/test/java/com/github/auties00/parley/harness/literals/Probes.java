package com.github.auties00.parley.harness.literals;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/// The probes of one test class, by the id of the table row each observes.
///
/// A probe reads what Parley does (a field of an encoded message, the interval between two packets, a value of the
/// public API) and never the production constant the row is about.
public final class Probes {
    /// The value probes and cap probes, by row id, in the order they were added.
    private final Map<String, Object> probes = new LinkedHashMap<>();

    private Probes() {
    }

    /// {@return an empty set of probes}
    public static Probes of() {
        return new Probes();
    }

    /// Adds the probe of a value row.
    ///
    /// @param id    the row id
    /// @param probe the probe
    /// @return this set
    public Probes value(String id, ValueProbe probe) {
        add(id, probe);
        return this;
    }

    /// Adds the probe of a cap row.
    ///
    /// @param id    the row id
    /// @param probe the probe
    /// @return this set
    public Probes cap(String id, CapProbe probe) {
        add(id, probe);
        return this;
    }

    private void add(String id, Object probe) {
        if (probes.putIfAbsent(id, probe) != null) {
            throw new IllegalArgumentException("two probes for " + id);
        }
    }

    /// {@return the probes by row id}
    Map<String, Object> byId() {
        return Collections.unmodifiableMap(probes);
    }

    /// Observes the value a value row is about.
    @FunctionalInterface
    public interface ValueProbe {
        /// {@return the observed value: a number, a [java.time.Duration], text, a collection, or an optional of one}
        ///
        /// @throws Exception when the probe cannot run
        Object observe() throws Exception;
    }
}

package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.harness.trace.subjects.DtlsSrtpSubject;
import com.github.auties00.parley.harness.trace.subjects.IcePairSubject;
import com.github.auties00.parley.harness.trace.subjects.IceSequenceSubject;
import com.github.auties00.parley.peer.JsepSequenceSubject;

import java.util.List;
import java.util.Optional;

/// The subjects whose trace files a build replays: a trace file names its subject on its first line, and this list
/// is where that name is looked up. A new subject is added here.
public final class TraceSubjects {
    /// The subjects.
    public static final List<TraceSubject> ALL = List.of(new IcePairSubject(), new JsepSequenceSubject(),
            IceSequenceSubject.sequence(), IceSequenceSubject.turnLong(), new DtlsSrtpSubject());

    private TraceSubjects() {
        throw new AssertionError("TraceSubjects cannot be instantiated");
    }

    /// {@return the subject of a name}
    ///
    /// @param name the name
    public static Optional<TraceSubject> named(String name) {
        return ALL.stream().filter(subject -> subject.name().equals(name)).findFirst();
    }
}

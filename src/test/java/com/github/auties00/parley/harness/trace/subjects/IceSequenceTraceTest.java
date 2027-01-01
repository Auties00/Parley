package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.trace.TraceCampaign;
import com.github.auties00.parley.harness.trace.ice.RuleTally;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/// The random sequences of two ICE agents and a TURN server that every build runs ([TraceCampaign],
/// [IceSequenceSubject]), the directed ones that build the situations a campaign meets too rarely
/// ([IceSequenceDirected]), and the account of every rule they applied, which fails a rule that judged nothing.
@DisplayName("trace harness: ICE and TURN sequences")
class IceSequenceTraceTest {
    @TestFactory
    @Timeout(value = 40, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the ICE and TURN rules in 50 random sequences, each mixed with parley.fuzz.seed, and in the "
            + "directed ones")
    Stream<DynamicNode> sequences() {
        var tally = new RuleTally("trace-ice-sequence-rules");
        var subject = IceSequenceSubject.sequence(tally);
        return Stream.of(TraceCampaign.cases(subject, 0x1CE5_0000L, 50, 12),
                IceSequenceDirected.cases(subject, 0x1CE5_D000L).stream(),
                // on the trace's clock the TURN refresher, which waits on real time, refreshes nothing, so the
                // expiry of an allocation is judged only by the real-time calls of IceTurnLongTraceTest
                Stream.<DynamicNode>of(DynamicTest.dynamicTest("every rule judged something",
                        () -> tally.verify(Set.of("turn.allocation-lifetime"))))).flatMap(nodes -> nodes);
    }
}

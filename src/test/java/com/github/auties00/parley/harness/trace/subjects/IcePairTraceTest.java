package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.DynamicNames;
import com.github.auties00.parley.harness.trace.TraceCampaign;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/// The random traces of two ICE agents that every build runs ([TraceCampaign], [IcePairSubject]), with the surefire
/// name of each written beside its display name ([DynamicNames]).
@DisplayName("trace harness: two ICE agents")
class IcePairTraceTest {
    @TestFactory
    @Timeout(value = 20, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the ICE rules in 50 random scenarios, each mixed with parley.fuzz.seed")
    Stream<DynamicNode> scenarios() {
        return DynamicNames.recorded(IcePairTraceTest.class, "scenarios",
                TraceCampaign.cases(new IcePairSubject(), 0x1CE_0000L, 50, 12).toList());
    }
}

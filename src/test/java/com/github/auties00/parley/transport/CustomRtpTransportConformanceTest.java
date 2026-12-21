package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import org.junit.jupiter.api.DisplayName;

/// Runs an application's own [CustomRtpTransport], one that tags every packet as protection would, through the
/// [RtpTransport] conformance kit.
@DisplayName("CustomRtpTransport conformance")
class CustomRtpTransportConformanceTest extends RtpTransportConformance {
    @Override
    protected Pair connect() {
        var link = new MemoryLink();
        return new Pair(new TaggingRtpTransport(link.left), new TaggingRtpTransport(link.right), link);
    }

    @Override
    protected boolean refusesRetiredSources() {
        return true;
    }
}

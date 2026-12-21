package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import org.junit.jupiter.api.DisplayName;

/// Runs [PlainRtpTransport] through the [RtpTransport] conformance kit.
@DisplayName("PlainRtpTransport conformance")
class PlainRtpTransportConformanceTest extends RtpTransportConformance {
    @Override
    protected Pair connect() {
        var link = new MemoryLink();
        return new Pair(PlainRtpTransport.over(link.left), PlainRtpTransport.over(link.right), link);
    }

    @Override
    protected boolean refusesRetiredSources() {
        return true;
    }
}

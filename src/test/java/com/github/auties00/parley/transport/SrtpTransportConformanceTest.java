package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;

/// Runs [SrtpTransport], keyed by the application, through the [RtpTransport] conformance kit.
@DisplayName("SrtpTransport conformance")
class SrtpTransportConformanceTest extends RtpTransportConformance {
    @Override
    protected Pair connect() {
        var link = new MemoryLink();
        var a = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 1);
        var b = SrtpKeyedTest.key(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, 2);
        return new Pair(SrtpTransport.keyed(link.left, SrtpKeying.directional(a, b), SrtpOptions.DEFAULT),
                SrtpTransport.keyed(link.right, SrtpKeying.directional(b, a), SrtpOptions.DEFAULT), link);
    }

    @Override
    protected boolean refusesRetiredSources() {
        return true;
    }
}

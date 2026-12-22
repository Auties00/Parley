package com.github.auties00.parley.dtls;

import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.rtp.session.RtpReceiveStream;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.transport.MediaTransport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.BiFunction;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/// The listener setters of the low-level layers take a `Consumer` of any supertype of their event, as the peer layer's
/// listeners do, so one generic sink serves every layer.
@DisplayName("low-level listener variance")
class ListenerVarianceTest {
    @Test
    @DisplayName("accepts a Consumer<Object> wherever a listener is set")
    void acceptsSupertypeConsumers() {
        BiConsumer<DtlsTransport, Consumer<Object>> dtls = DtlsTransport::setStateListener;
        BiConsumer<RtpReceiveStream, Consumer<Object>> stream = RtpReceiveStream::setPacketReceiver;
        BiFunction<IceAgent.Builder, Consumer<Object>, IceAgent.Builder> ice = IceAgent.Builder::eventListener;
        BiFunction<RtpSession.Builder, Consumer<Object>, RtpSession.Builder> arrivals = RtpSession.Builder::arrivalObserver;
        BiFunction<MediaTransport.Builder, Consumer<Object>, MediaTransport.Builder> media =
                MediaTransport.Builder::eventListener;
        Consumer<Object> sink = _ -> {
        };
        var iceBuilder = IceAgent.builder();
        assertSame(iceBuilder, ice.apply(iceBuilder, sink));
        var mediaBuilder = MediaTransport.builder();
        assertSame(mediaBuilder, media.apply(mediaBuilder, sink));
        assertEquals(5, Set.of(dtls, stream, ice, arrivals, media).size());
    }

    @Test
    @DisplayName("reports DTLS state changes to a Consumer<Object>")
    void dtlsStatesReachAGenericSink() throws Exception {
        var events = new LinkedBlockingQueue<Object>();
        Consumer<Object> sink = events::add;
        try (var pair = DtlsSecurityTest.connect(DtlsVersion.DTLS_1_3, Set.of(DtlsCipherSuite.values()))) {
            pair.client().setStateListener(sink);
            pair.client().close();
            assertEquals(DtlsState.CLOSED, events.poll(10, TimeUnit.SECONDS));
        }
    }
}

package com.github.auties00.parley.transport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// A media transport listener that leaves its thread's interrupt status set (the idiom after catching an
/// `InterruptedException` from a blocking call it made) must still get the later events, the `Failed` report of a
/// media timeout among them: the class doc promises one `Failed` report when an established transport fails.
@DisplayName("a media transport listener that restores its interrupt status")
@Timeout(30)
class EventListenerInterruptStatusTest {
    @Test
    @DisplayName("still receives the Failed report of a media timeout")
    void failedStillReported() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var loopback = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);
        try (var transport = MediaTransport.builder().mediaTimeout(Duration.ofMillis(300)).eventListener(event -> {
            events.add(event);
            if (event instanceof MediaTransportEvent.Established) {
                Thread.currentThread().interrupt();
            }
        }).buildUdp(loopback)) {
            // nobody listens there, so no media arrives and the media timeout fails the transport
            transport.establishPlain(new InetSocketAddress(InetAddress.getLoopbackAddress(), 9));
            assertInstanceOf(MediaTransportEvent.Established.class, events.poll(5, TimeUnit.SECONDS));
            var next = events.poll(5, TimeUnit.SECONDS);
            assertNotNull(next, "no event after the listener restored its interrupt status: the Failed report was lost");
            assertInstanceOf(MediaTransportEvent.Failed.class, next);
        }
    }
}

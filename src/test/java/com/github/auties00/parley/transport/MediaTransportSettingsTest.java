package com.github.auties00.parley.transport;

import com.github.auties00.parley.rtp.session.RtpDemuxer;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The settings and event values of [MediaTransport] at their edges: a media timeout too long to count in nanoseconds,
/// and `null` components of the events and failures it reports.
@DisplayName("MediaTransport settings and events")
@Timeout(30)
class MediaTransportSettingsTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    @Test
    @DisplayName("a media timeout of ChronoUnit.FOREVER never fires and kills no thread")
    void foreverMediaTimeout() throws Exception {
        List<Throwable> uncaught = new CopyOnWriteArrayList<>();
        ThreadFactory threads = task -> Thread.ofVirtual().uncaughtExceptionHandler((_, failure) -> uncaught.add(failure))
                .unstarted(task);
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var keys = SrtpTransportTest.Keys.of(suite, 4);
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        try (var a = MediaTransportTest.builder(events).threadFactory(threads)
                .mediaTimeout(ChronoUnit.FOREVER.getDuration()).buildUdp(LOOPBACK);
             var b = MediaTransportTest.builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK)) {
            a.establishSdes(b.localAddress().orElseThrow(), keys.first(suite), keys.second(suite));
            b.establishSdes(a.localAddress().orElseThrow(), keys.second(suite), keys.first(suite));
            b.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 10)));
            Thread.sleep(1500);
            assertEquals(List.of(), uncaught, "a thread of the transport died");
            assertTrue(events.stream().noneMatch(event -> event instanceof MediaTransportEvent.Failed), events.toString());
        }
    }

    @Test
    @DisplayName("a builder changed after build() leaves the transport it built as it was: listener and media timeout")
    void builderReuse() throws Exception {
        var suite = SrtpCryptoSuite.AEAD_AES_128_GCM;
        var keys = SrtpTransportTest.Keys.of(suite, 5);
        var first = new LinkedBlockingQueue<MediaTransportEvent>();
        var second = new LinkedBlockingQueue<MediaTransportEvent>();
        var builder = MediaTransportTest.builder(first);
        try (var a = builder.buildUdp(LOOPBACK);
             var b = MediaTransportTest.builder(new LinkedBlockingQueue<>()).buildUdp(LOOPBACK)) {
            builder.eventListener(second::add).mediaTimeout(Duration.ofMillis(300));
            try (var c = builder.buildUdp(LOOPBACK)) {
                a.establishSdes(b.localAddress().orElseThrow(), keys.first(suite), keys.second(suite));
                MediaTransportTest.next(first, MediaTransportEvent.Established.class);
                // no media flows: the 300 ms timeout belongs to c only, a keeps the default 30 s
                Thread.sleep(1500);
                assertTrue(first.stream().noneMatch(event -> event instanceof MediaTransportEvent.Failed), first.toString());
                assertEquals(List.of(), List.copyOf(second), "a's events reached the listener set after it was built");
            }
        }
    }

    @Test
    @DisplayName("a UDP read failure while buildUdp runs fails the transport it returns")
    void readFailureDuringBuild() throws Exception {
        for (var round = 0; round < 50; round++) {
            var release = new CountDownLatch(1);
            var threads = new AtomicInteger();
            // the path's reader is the first thread, the transport's event and watcher threads the next two: the read
            // fails while the transport is being constructed, before buildUdp hands it to the reader
            ThreadFactory factory = task -> {
                if (threads.incrementAndGet() == 3) {
                    release.countDown();
                }
                return Thread.ofVirtual().unstarted(task);
            };
            var events = new LinkedBlockingQueue<MediaTransportEvent>();
            try (var transport = MediaTransport.builder().networkStack(new FailingStack(release)).threadFactory(factory)
                    .eventListener(events::add).buildUdp(LOOPBACK)) {
                var failed = MediaTransportTest.next(events, MediaTransportEvent.Failed.class);
                assertTrue(failed.failure() instanceof MediaTransportFailure.PathFailed, failed.toString());
            }
        }
    }

    /// A stack whose one endpoint fails its first receive once `release` opens.
    private record FailingStack(CountDownLatch release) implements NetworkStack {
        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) {
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return local;
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) {
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    try {
                        release.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    throw new IOException("network down");
                }

                @Override
                public void close() {
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) {
            throw new UnsupportedOperationException();
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) {
            throw new UnsupportedOperationException();
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) {
            throw new UnsupportedOperationException();
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() {
            return List.of();
        }

        @Override
        public ThreadFactory threadFactory() {
            return Thread.ofVirtual().factory();
        }
    }

    @Test
    @DisplayName("events, failures and demux results refuse null components")
    void nullComponents() {
        assertThrows(NullPointerException.class, () -> new MediaTransportEvent.Ice(null));
        assertThrows(NullPointerException.class, () -> new MediaTransportEvent.DtlsStateChanged(null));
        assertThrows(NullPointerException.class, () -> new MediaTransportEvent.Established(null));
        assertThrows(NullPointerException.class, () -> new MediaTransportProtection.DtlsSrtp(null));
        assertThrows(NullPointerException.class, () -> new MediaTransportEvent.Failed(null));
        assertThrows(NullPointerException.class, () -> new MediaTransportFailure.DtlsFailed(null));
        assertThrows(NullPointerException.class, () -> new MediaTransportFailure.PathFailed((java.io.IOException) null));
        assertThrows(NullPointerException.class, () -> new RtpDemuxer.Result.Matched<String>(null));
        assertThrows(NullPointerException.class, () -> new RtpDemuxer.Result.Unmatched<String>(null));
    }
}

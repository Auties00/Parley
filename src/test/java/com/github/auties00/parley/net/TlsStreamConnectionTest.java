package com.github.auties00.parley.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import javax.net.ssl.SSLContext;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The TLS client handshake over a stream, when the thread factory refuses the thread that enforces its timeout.
@DisplayName("TLS over a stream")
@Timeout(30)
class TlsStreamConnectionTest {
    /// A connected stream that reads nothing and records its close.
    private static final class IdleStream implements StreamConnection {
        private final AtomicBoolean closed = new AtomicBoolean();

        @Override
        public InetSocketAddress localAddress() {
            return new InetSocketAddress("127.0.0.1", 1);
        }

        @Override
        public InetSocketAddress remoteAddress() {
            return new InetSocketAddress("127.0.0.1", 2);
        }

        @Override
        public int read(ByteBuffer destination) {
            return -1;
        }

        @Override
        public int write(ByteBuffer source) {
            var written = source.remaining();
            source.position(source.limit());
            return written;
        }

        @Override
        public boolean isOpen() {
            return !closed.get();
        }

        @Override
        public void close() {
            closed.set(true);
        }
    }

    @Test
    @DisplayName("closes the stream and reports a refused watchdog thread as an IllegalStateException")
    void refusedWatchdog() throws Exception {
        var plain = new IdleStream();
        // A factory may refuse a thread by returning null
        assertThrows(IllegalStateException.class, () -> StreamConnection.startTls(plain, SSLContext.getDefault(),
                "example.com", Duration.ofSeconds(5), _ -> null));
        assertTrue(plain.closed.get(), "the stream the handshake owned is closed");
    }
}

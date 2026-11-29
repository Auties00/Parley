package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Builds media transports with a thread factory that refuses a thread, as `ThreadFactory.newThread` may, and checks
/// that the sockets and threads started before the refusal are released.
@DisplayName("MediaTransport setup failures")
class SetupFailureTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    /// A virtual thread factory that records its threads and refuses the call numbered `refused` (from 1).
    static final class RefusingFactory implements ThreadFactory {
        final List<Thread> threads = new CopyOnWriteArrayList<>();
        private final AtomicInteger calls = new AtomicInteger();
        private final int refused;

        RefusingFactory(int refused) {
            this.refused = refused;
        }

        @Override
        public Thread newThread(Runnable task) {
            if (calls.incrementAndGet() == refused) {
                return null;
            }
            var thread = Thread.ofVirtual().unstarted(task);
            threads.add(thread);
            return thread;
        }

        void assertAllEnd() throws InterruptedException {
            for (var thread : threads) {
                thread.join(Duration.ofSeconds(5));
                assertTrue(!thread.isAlive(), "a thread started before the failure still runs");
            }
        }
    }

    /// A loopback stack that records whether each endpoint it bound was closed.
    static final class RecordingStack implements NetworkStack {
        final List<AtomicBoolean> closed = new CopyOnWriteArrayList<>();
        private final NetworkStack loopback = new LoopbackNetworkStack();
        private final ThreadFactory threads;

        RecordingStack(ThreadFactory threads) {
            this.threads = threads;
        }

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = loopback.bindUdp(local);
            var flag = new AtomicBoolean();
            closed.add(flag);
            return new DatagramEndpoint() {
                @Override
                public InetSocketAddress localAddress() {
                    return endpoint.localAddress();
                }

                @Override
                public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                    endpoint.send(datagram, remote);
                }

                @Override
                public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    flag.set(true);
                    endpoint.close();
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
            return threads;
        }

        void assertAllClosed() {
            assertTrue(!closed.isEmpty(), "nothing was bound");
            for (var flag : closed) {
                assertTrue(flag.get(), "an endpoint bound before the failure is still open");
            }
        }
    }

    @Test
    @DisplayName("buildUdp closes the bound socket and stops its reader when the event thread is refused")
    void udpEventThreadRefused() throws Exception {
        var threads = new RefusingFactory(2);
        var stack = new RecordingStack(Thread.ofVirtual().factory());
        assertThrows(IllegalStateException.class, () -> MediaTransport.builder().networkStack(stack)
                .threadFactory(threads).buildUdp(LOOPBACK));
        stack.assertAllClosed();
        threads.assertAllEnd();
    }

    @Test
    @DisplayName("buildUdp closes the bound socket when the reader thread is refused")
    void udpReaderThreadRefused() throws Exception {
        var threads = new RefusingFactory(1);
        var stack = new RecordingStack(Thread.ofVirtual().factory());
        assertThrows(IllegalStateException.class, () -> MediaTransport.builder().networkStack(stack)
                .threadFactory(threads).buildUdp(LOOPBACK));
        stack.assertAllClosed();
    }

    @Test
    @DisplayName("build closes the ICE agent it made when the transport's event thread is refused")
    void iceEventThreadRefused() throws Exception {
        var agentThreads = new RefusingFactory(Integer.MAX_VALUE);
        var stack = new RecordingStack(agentThreads);
        assertThrows(IllegalStateException.class, () -> MediaTransport.builder().networkStack(stack)
                .threadFactory(new RefusingFactory(1)).build());
        assertTrue(!agentThreads.threads.isEmpty(), "the agent started no thread");
        agentThreads.assertAllEnd();
    }
}

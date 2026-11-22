package com.github.auties00.parley.ice;

import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.turn.TurnAllocation;
import com.github.auties00.parley.turn.TurnClient;

import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/// The network resource behind a local candidate, the one datagrams of its pairs leave through.
sealed interface IcePath {
    /// A UDP socket: host candidates and the server-reflexive candidates based on them.
    ///
    /// @param endpoint the socket
    record UdpPath(DatagramEndpoint endpoint) implements IcePath {
    }

    /// A TURN allocation: relayed candidates.
    ///
    /// @param client     the client holding the allocation
    /// @param allocation the allocation
    record RelayPath(TurnClient client, TurnAllocation allocation) implements IcePath {
    }

    /// A listening TCP socket: passive TCP host candidates, whose pairs each own an accepted [TcpLink].
    ///
    /// @param listener the listener
    record TcpPassivePath(StreamListener listener) implements IcePath {
    }

    /// The local address active TCP host candidates connect from; each pair opens its own [TcpLink].
    ///
    /// @param address the local address
    record TcpActivePath(InetAddress address) implements IcePath {
    }

    /// One TCP connection of an ICE-TCP pair, framing every datagram with the two-byte length of RFC 4571.
    ///
    /// Frames are written by a [FrameWriter], so a sender, the agent's timer included, never blocks on a stalled
    /// connection: a frame that does not fit the writer's queue is refused like a datagram the network drops, and a
    /// write that makes no progress for the stall timeout closes the connection, which ends its reader.
    ///
    /// ```text
    ///  0                   1                   2                   3
    ///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    /// -----------------------------------------------------------------
    /// |             LENGTH            |  STUN, DTLS, RTP or RTCP ...  |
    /// -----------------------------------------------------------------
    /// ```
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4571.html RFC 4571: Framing Real-time Transport Protocol (RTP) and RTP Control Protocol (RTCP) Packets over Connection-Oriented Transport
    /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
    final class TcpLink implements AutoCloseable {
        /// The longest a link whose output is ending keeps writing its queued frames and reading the peer's, in the
        /// background, until the peer's end of the stream, before it is closed anyway: a peer still reading a backlog
        /// of frames (a writer queue of media and the buffers of both stacks) reaches the goodbye and closes its side
        /// well within it, while one that never does holds the connection no longer than this.
        static final Duration CLOSE_LINGER = Duration.ofSeconds(5);

        /// The connection.
        private final StreamConnection connection;

        /// The writer of the connection's frames.
        private final FrameWriter writer;

        /// Whether the connection was accepted and no valid check claimed it yet.
        private final AtomicBoolean unclaimed = new AtomicBoolean();

        /// Counted down once [#readLoop(FrameReceiver)] returns.
        private final CountDownLatch readerDone = new CountDownLatch(1);

        /// Whether [#readLoop(FrameReceiver)] started.
        private volatile boolean reading;

        /// Whether the link is closing, so the frames still read are discarded rather than handed on.
        private volatile boolean discarding;

        /// Creates a link over a connection and starts its writer thread.
        ///
        /// @param connection    the connection
        /// @param threadFactory the factory of the writer thread
        /// @param clock         the clock of the stall timeout
        /// @param stallTimeout  the longest one frame's write may take before the connection is closed
        TcpLink(StreamConnection connection, ThreadFactory threadFactory, MonotonicClock clock, Duration stallTimeout) {
            this.connection = connection;
            this.writer = new FrameWriter(connection, threadFactory, clock, FrameWriter.DEFAULT_MAX_QUEUED_BYTES,
                    stallTimeout, () -> {
                    });
        }

        /// {@return the peer's address}
        InetSocketAddress remoteAddress() {
            return connection.remoteAddress();
        }

        /// Queues one datagram as a frame and returns at once; the datagram's bytes are copied. A full queue makes room
        /// by dropping its oldest frames, so the datagram is always queued.
        ///
        /// @throws IOException if the datagram is longer than 65535 bytes, or the connection failed or closed
        void send(ByteBuffer datagram) throws IOException {
            send(datagram, null);
        }

        /// Queues one datagram as a frame, as [#send(ByteBuffer)] does, reporting to `accounting` whether it was
        /// written or discarded.
        ///
        /// @param accounting told once the frame was written or discarded, with the datagram's length, or `null` for
        ///                   none; not told when this method throws
        /// @throws IOException if the datagram is longer than 65535 bytes, or the connection failed or closed
        void send(ByteBuffer datagram, FrameWriter.Accounting accounting) throws IOException {
            var length = datagram.remaining();
            if (length > 0xFFFF) {
                throw new IOException("datagram longer than 65535 bytes");
            }
            var frame = writer.acquire(2 + length);
            frame.putShort((short) length).put(datagram).flip();
            if (!writer.submit(frame, accounting, length)) {
                throw new IOException("the frame is longer than the ICE-TCP send queue");
            }
        }

        /// {@return the frames dropped because the writer's queue was full}
        long droppedFrames() {
            return writer.dropped();
        }

        /// Reads frames until the connection ends, handing each to `receiver` until the link starts closing and
        /// discarding them from then on.
        ///
        /// @throws IOException when the connection ends or fails
        void readLoop(FrameReceiver receiver) throws IOException {
            reading = true;
            try {
                readFrames(receiver);
            } finally {
                readerDone.countDown();
            }
        }

        /// Reads frames until the connection ends.
        private void readFrames(FrameReceiver receiver) throws IOException {
            var buffer = ByteBuffer.allocate(2 * (0xFFFF + 2));
            while (true) {
                if (connection.read(buffer) < 0) {
                    throw new EOFException("ICE-TCP connection closed");
                }
                buffer.flip();
                while (buffer.remaining() >= 2) {
                    var length = buffer.getShort(buffer.position()) & 0xFFFF;
                    if (buffer.remaining() < 2 + length) {
                        break;
                    }
                    if (!discarding) {
                        receiver.receive(buffer.slice(buffer.position() + 2, length));
                        // the library never interrupts this thread, so an interrupt status is one the receiver left
                        // set, which would make the next read close the interruptible channel and end the connection
                        Thread.interrupted();
                    }
                    buffer.position(buffer.position() + 2 + length);
                }
                buffer.compact();
            }
        }

        /// Marks an accepted connection as waiting to be claimed by a valid check.
        void markUnclaimed() {
            unclaimed.set(true);
        }

        /// {@return whether the connection waits to be claimed}
        boolean isUnclaimed() {
            return unclaimed.get();
        }

        /// Claims the connection.
        ///
        /// @return whether it was unclaimed until now
        boolean claim() {
            return unclaimed.compareAndSet(true, false);
        }

        /// Stops the writer, discarding the frames it has not written, and closes the connection.
        ///
        /// A graceful close first [ends the output][#shutdownOutput()] and [waits for the peer's end of the
        /// stream][#awaitEnd(Duration)].
        @Override
        public void close() {
            writer.close();
            closeConnection();
        }

        /// Stops taking datagrams and ends the connection's output once the frames already queued are written; the
        /// reader goes on reading, discarding the frames, until the peer's end of the stream. Returns at once.
        ///
        /// A send only queues its frame, so the last datagrams of a session (a DTLS `close_notify`, an SCTP `ABORT`)
        /// would be lost to a close that follows them at once. The end of the output follows those frames, so the peer
        /// reads them all and then the end of the stream, which makes it close its side.
        void shutdownOutput() {
            discarding = true;
            writer.shutdownOutput();
        }

        /// {@return whether no reader runs on the link: it ended, or never started}
        boolean readerEnded() {
            return !reading || readerDone.getCount() == 0;
        }

        /// Waits at most `timeout` for the reader to end, which it does at the peer's end of the stream.
        ///
        /// A TCP connection closed while bytes it received are still unread is reset rather than ended, and the peer
        /// then discards what it had not read yet: the goodbye frames written just before. Reading until the peer's
        /// end of the stream leaves nothing unread when the connection closes. Returns at once when no reader runs;
        /// an interrupt ends the wait early and is kept on the thread.
        ///
        /// @param timeout the longest the call waits
        void awaitEnd(Duration timeout) {
            if (readerEnded()) {
                return;
            }
            try {
                readerDone.await(timeout.toNanos(), TimeUnit.NANOSECONDS);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        }

        /// Closes the connection.
        private void closeConnection() {
            try {
                connection.close();
            } catch (IOException _) {
                // A failed close leaves nothing to release.
            }
        }

        /// Receives the frames of a link.
        @FunctionalInterface
        interface FrameReceiver {
            /// Handles one frame's payload, valid only during the call.
            void receive(ByteBuffer frame);
        }
    }
}

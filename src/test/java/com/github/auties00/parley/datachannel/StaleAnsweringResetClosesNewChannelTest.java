package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/// A negotiated channel closed before the association is established has its outgoing stream reset once it is, and
/// the peer's answering reset is expected and not answered again. The stream id must stay taken until that answer
/// arrives, not only until this side's own reset completes: a channel given the id in between would be closed on
/// both sides by the late answer, a reset meant for the stream's previous use. Here the peer's answering reset
/// request is lost once, as any packet may be, so it arrives a retransmission timeout later.
@DisplayName("A late answering reset and a channel that reuses its stream")
@Timeout(60)
class StaleAnsweringResetClosesNewChannelTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    /// {@return whether an SCTP packet carries a RE-CONFIG chunk with an Outgoing SSN Reset Request parameter}
    private static boolean carriesResetRequest(ByteBuffer packet) {
        var offset = packet.position() + 12;
        var end = packet.limit();
        while (offset + 4 <= end) {
            var type = packet.get(offset) & 0xFF;
            var length = packet.getShort(offset + 2) & 0xFFFF;
            if (length < 4) {
                return false;
            }
            if (type == 130) {
                var parameter = offset + 4;
                var chunkEnd = Math.min(end, offset + length);
                while (parameter + 4 <= chunkEnd) {
                    var parameterType = packet.getShort(parameter) & 0xFFFF;
                    var parameterLength = packet.getShort(parameter + 2) & 0xFFFF;
                    if (parameterType == 13) {
                        return true;
                    }
                    if (parameterLength < 4) {
                        break;
                    }
                    parameter += (parameterLength + 3) & ~3;
                }
            }
            offset += (length + 3) & ~3;
        }
        return false;
    }

    @Test
    @DisplayName("keeps a channel open that took the stream of a negotiated channel closed before the start")
    void newChannelSurvivesLateAnswer() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        // The first reset request the server sends, its answer to the client's reset of stream 0, is lost
        var lost = new AtomicBoolean();
        pipe[1].setDatagramDrop((_, datagram) -> carriesResetRequest(datagram) && lost.compareAndSet(false, true));

        // A negotiated channel the server never creates, closed before the association is up: stream 0 is reset
        // once it is
        client.createDataChannel("early", DataChannelInit.reliable().withNegotiatedId(0)).close();

        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
        thread.join();
        assertNull(failure.get());

        // The client's reset of stream 0 completes; the server's answer was lost and is retransmitted later
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!lost.get() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertEquals(true, lost.get(), "precondition: the server answered the reset");
        Thread.sleep(100);

        var channel = client.createDataChannel("victim", DataChannelInit.reliable());
        assertNotEquals(OptionalInt.of(0), channel.id(), "stream 0 was given away before the peer's answering reset");
        var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        channel.send("hello");
        assertEquals(new DataChannelMessage.Text("hello"), remote.receive(TIMEOUT).orElseThrow());

        // The server's answering reset arrives a retransmission timeout later
        Thread.sleep(4000);
        assertEquals(DataChannelState.OPEN, channel.readyState(), "a reset that answered the closing of the stream's"
                + " previous use closed the channel created on it since");
        assertEquals(DataChannelState.OPEN, remote.readyState());

        // The answer frees stream 0 for the next channel
        var next = client.createDataChannel("next", DataChannelInit.reliable());
        assertEquals(OptionalInt.of(0), next.id(), "the peer's answering reset did not free stream 0");
        server.acceptDataChannel(TIMEOUT).orElseThrow();
        next.send("again");
        assertEquals(DataChannelState.OPEN, next.readyState());
    }
}

package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelEvent;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentest4j.AssertionFailedError;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Data channels of two loopback peer connections across their lifecycle: closed as soon as they open, created
/// between the answer and the association, and read through the SCTP view while DTLS restarts.
@DisplayName("peer data channel lifecycle")
@Timeout(180)
class PeerDataChannelLifecycleTest {
    @Test
    @DisplayName("closes both sides of a channel closed right after it opens, every time")
    void closeRightAfterOpen() throws Exception {
        try (var a = peer(); var b = peer()) {
            var remote = new LinkedBlockingQueue<DataChannel>();
            b.pc.addListener(event -> {
                if (event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                    remote.add(channel);
                }
            });
            var first = a.pc.createDataChannel("warmup");
            connect(a, b);
            assertTrue(first.awaitOpen(Loopback.TIMEOUT));
            var firstId = OptionalInt.empty();
            for (var round = 0; round < 25; round++) {
                var channel = a.pc.createDataChannel("round-" + round);
                assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
                if (firstId.isEmpty()) {
                    firstId = channel.id();
                }
                channel.close();
                assertTrue(channel.awaitClosed(Duration.ofSeconds(5)),
                        "round " + round + ": the channel stays " + channel.readyState());
                var other = remote.poll(Loopback.TIMEOUT.toSeconds(), TimeUnit.SECONDS);
                while (other != null && other.label().equals("warmup")) {
                    other = remote.poll(Loopback.TIMEOUT.toSeconds(), TimeUnit.SECONDS);
                }
                assertNotNull(other, "round " + round + ": the peer announces the channel");
                assertTrue(other.awaitClosed(Duration.ofSeconds(5)),
                        "round " + round + ": the peer's channel stays " + other.readyState());
            }
            var reused = a.pc.createDataChannel("after");
            assertTrue(reused.awaitOpen(Loopback.TIMEOUT));
            assertEquals(firstId, reused.id(), "every closed channel freed its stream id");
        }
    }

    @Test
    @DisplayName("receives messages up to the maximum size its configuration announces, past the 256 KiB default")
    void configuredMaxMessageSize() throws Exception {
        var size = 1 << 20;
        try (var a = peer(builder -> builder.dataChannels(
                com.github.auties00.parley.datachannel.SctpConfig.defaults().withMaxMessageSize(size)));
             var b = peer()) {
            var channel = a.pc.createDataChannel("large");
            connect(a, b);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            assertTrue(remote.awaitOpen(Loopback.TIMEOUT));
            assertEquals(size, remote.maxMessageSize(), "the peer reads a's a=max-message-size");
            var payload = new byte[size];
            // seed: the message's content is irrelevant, only its size
            new java.util.Random(1).nextBytes(payload);
            remote.send(java.nio.ByteBuffer.wrap(payload));
            var message = channel.receive(Loopback.TIMEOUT).orElseThrow();
            assertEquals(java.nio.ByteBuffer.wrap(payload),
                    assertInstanceOf(com.github.auties00.parley.datachannel.DataChannelMessage.Binary.class, message)
                            .value());
        }
    }

    @Test
    @DisplayName("fails and closes the channels when the answer rejects the data section")
    void rejectedDataSection() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.pc.addTransceiver(com.github.auties00.parley.media.MediaKind.AUDIO);
            var channel = a.pc.createDataChannel("rejected");
            var events = channel.events();
            a.pc.setLocalDescription(a.pc.createOffer());
            b.pc.setRemoteDescription(a.gatheredDescription());
            b.pc.setLocalDescription(b.pc.createAnswer());
            var answer = b.gatheredDescription().sdp().replaceFirst("m=application \\d+", "m=application 0")
                    .replaceFirst("a=group:BUNDLE 0 1", "a=group:BUNDLE 0");
            a.pc.setRemoteDescription(JsepDescription.answer(answer));
            assertTrue(channel.awaitClosed(Duration.ofSeconds(5)), "the channel stays " + channel.readyState());
            var seen = new java.util.ArrayList<DataChannelEvent>();
            try (events) {
                // The channel closed, so its stream ended after the events it queued
                for (var event : events) {
                    seen.add(event);
                }
            }
            assertErrorThenClose(seen);
            assertTrue(a.pc.sctp().isEmpty());
        }
    }

    @Test
    @DisplayName("fails and closes the channels and the SCTP transport when the DTLS handshake fails, without close()")
    void failedDtlsHandshake() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("doomed");
            var events = channel.events();
            a.pc.setLocalDescription(a.pc.createOffer());
            var sctp = a.pc.sctp();
            b.pc.setRemoteDescription(a.gatheredDescription());
            b.pc.setLocalDescription(b.pc.createAnswer());
            // A fingerprint the peer's certificate does not match fails the handshake
            var answer = b.gatheredDescription().sdp().lines()
                    .map(line -> !line.startsWith("a=fingerprint:") ? line
                            : line.substring(0, line.length() - 1) + (line.endsWith("0") ? "1" : "0"))
                    .collect(java.util.stream.Collectors.joining("\r\n", "", "\r\n"));
            a.pc.setRemoteDescription(JsepDescription.answer(answer));
            var waiter = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    channel.awaitOpen();
                } catch (Throwable throwable) {
                    waiter.set(throwable);
                }
            });
            assertTrue(channel.awaitClosed(Loopback.TIMEOUT), "the channel stays " + channel.readyState());
            thread.join(Duration.ofSeconds(5));
            assertInstanceOf(java.nio.channels.ClosedChannelException.class, waiter.get(),
                    "the untimed awaitOpen() ends");
            sctp.ifPresent(view -> assertEquals(SctpTransportState.CLOSED, view.state()));
            assertEquals(SctpTransportState.CLOSED,
                    a.pc.sctp().map(view -> view.state()).orElse(SctpTransportState.CLOSED));
            var seen = new java.util.ArrayList<DataChannelEvent>();
            try (events) {
                for (var event : events) {
                    seen.add(event);
                }
            }
            assertErrorThenClose(seen);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("misorderedFailures")
    @DisplayName("rejects an event order where the error does not come before the close")
    void errorThenCloseRejectsMisorder(String name, List<DataChannelEvent> events) {
        assertThrows(AssertionFailedError.class, () -> assertErrorThenClose(events), name);
    }

    @Test
    @DisplayName("accepts the error, closing, closed order")
    void errorThenCloseAcceptsOrder() {
        var failed = new DataChannelEvent.Failed(new IOException("handshake"), OptionalInt.empty());
        assertErrorThenClose(List.of(failed, new DataChannelEvent.Closing(), new DataChannelEvent.Closed()));
        assertErrorThenClose(List.of(new DataChannelEvent.Opened(), failed, new DataChannelEvent.Closed()));
    }

    static Stream<Arguments> misorderedFailures() {
        var failed = new DataChannelEvent.Failed(new IOException("handshake"), OptionalInt.empty());
        var closing = new DataChannelEvent.Closing();
        var closed = new DataChannelEvent.Closed();
        return Stream.of(
                Arguments.of("error after the close", List.of(closing, closed, failed)),
                Arguments.of("error after closing", List.of(closing, failed, closed)),
                Arguments.of("no error", List.of(closing, closed)),
                Arguments.of("no close", List.of(failed, closing)),
                Arguments.of("two closes", List.of(failed, closed, closed)));
    }

    /// Asserts the W3C order of a failed channel's events: a [DataChannelEvent.Failed] comes before any
    /// [DataChannelEvent.Closing], and one [DataChannelEvent.Closed] comes last.
    private static void assertErrorThenClose(List<DataChannelEvent> seen) {
        var failed = -1;
        for (var i = 0; i < seen.size() && failed < 0; i++) {
            if (seen.get(i) instanceof DataChannelEvent.Failed) {
                failed = i;
            }
        }
        assertTrue(failed >= 0, "the channel reports an error: " + seen);
        var closing = seen.indexOf(new DataChannelEvent.Closing());
        assertTrue(closing < 0 || failed < closing, "the error comes before closing: " + seen);
        var closed = seen.indexOf(new DataChannelEvent.Closed());
        assertTrue(closed > failed, "the error comes before the close: " + seen);
        assertEquals(seen.size() - 1, closed, "the close is the last event, raised once: " + seen);
    }

    @Test
    @DisplayName("starts the association a channel created after the peer closed the last one runs on")
    void channelAfterAssociationClosed() throws Exception {
        try (var a = peer(builder -> builder.handshakeTimeout(Duration.ofSeconds(3))); var b = peer()) {
            var first = a.pc.createDataChannel("first");
            connect(a, b);
            assertTrue(first.awaitOpen(Loopback.TIMEOUT));
            b.pc.close();
            assertTrue(first.awaitClosed(Loopback.TIMEOUT), "the peer's shutdown closes the channel");
            var late = a.pc.createDataChannel("late");
            // The new association starts at once and, with no peer to answer it, fails within the handshake timeout
            // rather than leaving the channel connecting until a renegotiation.
            assertTrue(late.awaitClosed(Duration.ofSeconds(15)), "the late channel stays " + late.readyState());
        }
    }

    @Test
    @DisplayName("assigns ids and reports the peer's maximum message size once the answer is applied")
    void negotiatedBeforeConnecting() throws Exception {
        try (var a = peer(); var b = peer()) {
            a.pc.createDataChannel("offered");
            a.pc.setLocalDescription(a.pc.createOffer());
            b.pc.setRemoteDescription(a.gatheredDescription());
            b.pc.setLocalDescription(b.pc.createAnswer());
            var answer = b.gatheredDescription();
            var channel = b.pc.createDataChannel("before-connect");
            assertTrue(channel.id().isPresent(), "the answerer's DTLS role is known, so is the id");
            var view = b.pc.sctp().orElseThrow();
            assertEquals(SctpTransportState.CONNECTING, view.state());
            assertEquals(262_144, view.maxMessageSize(), "the offer's a=max-message-size, not the default");
            assertEquals(262_144, channel.maxMessageSize());
            var id = channel.id();
            a.pc.setRemoteDescription(answer);
            assertTrue(channel.awaitOpen(Loopback.TIMEOUT));
            assertEquals(id, channel.id(), "the id given at negotiation is the one used");
            var echo = a.await(PeerConnectionEvent.RemoteDataChannel.class,
                    event -> event.channel().label().equals("before-connect")).channel();
            assertEquals(id, echo.id());
        }
    }

    @Test
    @DisplayName("keeps the SCTP view readable while DTLS restarts, and the association and its channels carry on")
    void viewAcrossDtlsRestart() throws Exception {
        try (var a = peer(); var b = peer()) {
            var before = a.pc.createDataChannel("before");
            connect(a, b);
            assertTrue(before.awaitOpen(Loopback.TIMEOUT));
            var view = a.pc.sctp().orElseThrow();
            var failure = new AtomicReference<Throwable>();
            var reading = new java.util.concurrent.atomic.AtomicBoolean(true);
            var reader = Thread.ofVirtual().start(() -> {
                while (reading.get()) {
                    try {
                        view.state();
                        view.maxMessageSize();
                        view.maxChannels();
                        view.toString();
                    } catch (Throwable throwable) {
                        failure.compareAndSet(null, throwable);
                    }
                }
            });
            a.pc.setLocalDescription(a.pc.createOffer());
            var offer = a.gatheredDescription();
            b.pc.setRemoteDescription(new JsepDescription(offer.type(), offer.sdp().replaceAll("a=tls-id:\\S+",
                    "a=tls-id:restarted0123456789abcdef")));
            b.pc.setLocalDescription(b.pc.createAnswer());
            a.pc.setRemoteDescription(b.gatheredDescription());
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class,
                    event -> event.channel().label().equals("before")).channel();
            // RFC 8841 section 10.5: a new DTLS association leaves the SCTP association unaffected
            before.send("across the restart");
            assertEquals("across the restart",
                    assertInstanceOf(DataChannelMessage.Text.class, remote.receive()).value());
            var after = a.pc.createDataChannel("after");
            assertTrue(after.awaitOpen(Loopback.TIMEOUT));
            reading.set(false);
            reader.join();
            assertNull(failure.get(), () -> "reading the view failed: " + failure.get());
            assertEquals(SctpTransportState.CONNECTED, view.state());
            assertEquals(DataChannelState.OPEN, before.readyState(), "the channel carries on");
            assertEquals(DataChannelState.OPEN, after.readyState());
        }
    }
}

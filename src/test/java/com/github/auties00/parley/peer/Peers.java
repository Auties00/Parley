package com.github.auties00.parley.peer;

import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.sdp.SessionDescription;

import java.time.Duration;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

/// Builds peer connections over a [FakeBackend] and runs offer/answer exchanges between them.
final class Peers {
    private Peers() {
    }

    /// A connection, its fake backend and a stream of its events opened at creation.
    record Peer(PeerConnection pc, FakeBackend backend, EventStream<PeerConnectionEvent> events) {
        /// {@return the events raised since the last call, without waiting; after the end, the ones queued before it}
        List<PeerConnectionEvent> drain() {
            var result = new ArrayList<PeerConnectionEvent>();
            try {
                for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
                    result.add(event.get());
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            } catch (java.util.NoSuchElementException ended) {
                // The connection closed and every event it raised was taken
            }
            return result;
        }

        /// {@return how many events of `type` were raised since the last drain}
        long count(Class<? extends PeerConnectionEvent> type) {
            return drain().stream().filter(type::isInstance).count();
        }
    }

    /// {@return a connection with the default configuration}
    static Peer peer() {
        return peer(UnaryOperator.identity());
    }

    /// {@return a connection configured by `configure`}
    static Peer peer(UnaryOperator<Configuration.Builder> configure) {
        var backend = new AtomicReference<FakeBackend>();
        var pc = PeerConnection.create(configure.apply(Configuration.builder()).build(), (configuration, listener) -> {
            var fake = new FakeBackend(configuration, listener);
            backend.set(fake);
            return fake;
        });
        return new Peer(pc, backend.get(), pc.events());
    }

    /// Runs one complete exchange: `offerer` offers, `answerer` answers.
    static void negotiate(Peer offerer, Peer answerer) {
        var offer = offerer.pc().createOffer();
        offerer.pc().setLocalDescription(offer);
        answerer.pc().setRemoteDescription(offer);
        var answer = answerer.pc().createAnswer();
        answerer.pc().setLocalDescription(answer);
        offerer.pc().setRemoteDescription(answer);
    }

    /// Reports every transport of the last negotiation connected, ICE and DTLS, so `peer` reaches
    /// [PeerConnectionState#CONNECTED] as a connection whose transports came up does.
    static void connected(Peer peer) {
        for (var transport : peer.backend().last().transports()) {
            peer.backend().listener.onIceState(transport.id(), com.github.auties00.parley.ice.IceTransportState.CONNECTED);
            peer.backend().listener.onDtlsState(transport.id(), com.github.auties00.parley.dtls.DtlsState.CONNECTED);
        }
    }

    /// {@return the parsed SDP of a description}
    static SessionDescription parse(JsepDescription description) {
        try {
            return SessionDescription.parse(description.sdp());
        } catch (com.github.auties00.parley.sdp.SdpFormatException exception) {
            throw new java.io.UncheckedIOException(exception);
        }
    }
}

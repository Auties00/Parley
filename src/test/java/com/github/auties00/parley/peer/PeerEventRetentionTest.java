package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The peer connection's event stream keeps the event that hands over a data channel the peer opened while that
/// channel is open, since nothing else gives the application the channel.
@DisplayName("peer connection event retention")
class PeerEventRetentionTest {
    /// A datagram transport that loses everything, so an association over it never starts.
    private static final class Void implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    @Test
    @DisplayName("never drops RemoteDataChannel for an open channel when the reader falls behind; a closed one may go")
    void remoteChannelsKept() throws Exception {
        var peer = Peers.peer();
        try (var association = SctpTransport.overDatagrams(new Void(), SctpConfig.defaults());
             var events = peer.pc().events()) {
            var open = new ArrayList<DataChannel>();
            var count = EventSource.DEFAULT_CAPACITY + 100;
            DataChannel closed = null;
            for (var index = 0; index < count; index++) {
                var channel = association.createDataChannel("c" + index, DataChannelInit.reliable());
                if (index == 1) {
                    channel.close();
                    assertEquals(DataChannelState.CLOSED, channel.readyState());
                    closed = channel;
                } else {
                    open.add(channel);
                }
                peer.backend().listener.onDataChannel(channel);
            }
            var seen = new HashSet<DataChannel>();
            for (var event = events.next(Duration.ZERO); event.isPresent(); event = events.next(Duration.ZERO)) {
                if (event.get() instanceof PeerConnectionEvent.RemoteDataChannel(var channel)) {
                    seen.add(channel);
                }
            }
            assertTrue(seen.containsAll(open), "every open channel's event is delivered: " + seen.size() + " of "
                    + open.size());
            assertFalse(seen.contains(closed), "the closed channel's event was the one dropped");
            assertTrue(events.dropped() > 0);
        } finally {
            peer.pc().close();
        }
    }

    @Test
    @DisplayName("stops taking the peer's channels while every reader holds the bound of undelivered channel events")
    void acceptsBounded() throws Exception {
        var peer = Peers.peer();
        try (var association = SctpTransport.overDatagrams(new Void(), SctpConfig.defaults())) {
            var listener = peer.backend().listener;
            for (var index = 0; index < SctpTransport.MAX_PENDING_INCOMING_CHANNELS; index++) {
                assertTrue(listener.acceptsDataChannel(), "channel " + index);
                listener.onDataChannel(association.createDataChannel("c" + index, DataChannelInit.reliable()));
            }
            assertFalse(listener.acceptsDataChannel(), "the only reader holds the bound undelivered");
            var taken = peer.events().next();
            assertTrue(taken instanceof PeerConnectionEvent.RemoteDataChannel);
            assertTrue(listener.acceptsDataChannel(), "the reader took one");
            listener.onDataChannel(association.createDataChannel("last", DataChannelInit.reliable()));
            assertFalse(listener.acceptsDataChannel());
            try (var events = peer.pc().events()) {
                assertTrue(listener.acceptsDataChannel(), "a reader that keeps up takes the peer's next channel");
            }
        } finally {
            peer.pc().close();
        }
    }
}

package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/// A [MemoryNetworkStack.Network] whose datagrams cross a trace's links: a datagram from an address of side A takes
/// the forward link, one from side B the backward link; one from an address of neither side (a STUN or TURN server
/// the test runs) takes the link toward the side its destination belongs to.
///
/// With [Delivery#SCHEDULED] delivery each datagram is routed by a task of the trace's scheduler, which then waits
/// until the receiving endpoint's reader read it and came back for the next one, so whatever the receiver does with
/// it (an answer, a state change) happens before the next task: the trace runs one event at a time and replays
/// exactly. [Delivery#INLINE] routes a datagram without delay on the sending thread, and [Delivery#THREADED] on the
/// link's own thread, without waiting for the reader.
public final class TraceNetwork {
    private final TraceContext context;
    private final MemoryNetworkStack.Network network = new MemoryNetworkStack.Network();
    private final Map<InetAddress, Side> sides = new ConcurrentHashMap<>();
    private final TraceLink forward;
    private final TraceLink backward;
    private final List<Consumer<MemoryNetworkStack.Sent>> taps = new CopyOnWriteArrayList<>();
    private final List<Consumer<MemoryNetworkStack.Sent>> deliveries = new CopyOnWriteArrayList<>();

    /// Creates the network of a trace.
    ///
    /// @param context the trace
    TraceNetwork(TraceContext context) {
        this.context = context;
        this.forward = context.link("net.forward", Side.A, this::awaitRead);
        this.backward = context.link("net.backward", Side.B, this::awaitRead);
        network.transit((sent, route) -> {
            taps.forEach(tap -> tap.accept(sent));
            link(sent).transmit(sent.bytes(), _ -> {
                deliveries.forEach(delivery -> delivery.accept(sent));
                route.run();
            });
        });
    }

    /// {@return the underlying network, for NATs and the recorded datagrams}
    public MemoryNetworkStack.Network network() {
        return network;
    }

    /// Creates a stack whose host is on a side, with one interface per address.
    ///
    /// @param side      the side
    /// @param addresses the host's IP addresses, as literals
    /// @return the stack
    public MemoryNetworkStack stack(Side side, String... addresses) {
        var interfaces = new ArrayList<NetworkInterfaceAddress>();
        for (var index = 0; index < addresses.length; index++) {
            var address = InetAddress.ofLiteral(addresses[index]);
            register(side, address);
            interfaces.add(new NetworkInterfaceAddress("eth" + index, address,
                    address instanceof java.net.Inet4Address ? 24 : 64, false, false, false));
        }
        return new MemoryNetworkStack(network, interfaces);
    }

    /// Puts an address on a side, such as the public address of a NAT the side's host sits behind.
    ///
    /// @param side    the side
    /// @param address the address
    public void register(Side side, InetAddress address) {
        sides.put(address, side);
    }

    /// Hands every datagram sent from now on to `tap` before its link decides its fate, such as a
    /// [com.github.auties00.parley.harness.wire.Capture].
    ///
    /// @param tap the tap
    public void tap(Consumer<MemoryNetworkStack.Sent> tap) {
        taps.add(tap);
    }

    /// Hands `delivery` every copy of a datagram the links deliver, on the thread that delivers it and just before the
    /// receiving endpoint gets it: once per copy, so a duplicated datagram is handed over twice and a lost one never,
    /// which is the network's own record of what each receiver was given. A NAT or an endpoint may still refuse what
    /// is delivered.
    ///
    /// @param delivery the observer; it must not block, and it runs on whatever thread the delivery mode names,
    ///                 possibly one inside a Parley layer's send
    public void onDelivery(Consumer<MemoryNetworkStack.Sent> delivery) {
        deliveries.add(delivery);
    }

    /// {@return the link that carries datagrams from a side}
    ///
    /// @param from the sending side
    public TraceLink link(Side from) {
        return from == Side.A ? forward : backward;
    }

    /// {@return every datagram sent so far, lost ones included}
    public List<MemoryNetworkStack.Sent> sent() {
        return network.sent();
    }

    /// {@return the link a datagram takes}
    private TraceLink link(MemoryNetworkStack.Sent sent) {
        var from = sides.get(sent.from().getAddress());
        if (from == null) {
            var to = sides.get(sent.to().getAddress());
            from = to == null ? Side.A : to.other();
        }
        return from == Side.A ? forward : backward;
    }

    /// Waits until the endpoints read every datagram routed so far.
    private void awaitRead() {
        context.awaitNetwork(network);
    }

    /// {@return the side of an address, or `null` when it is on neither}
    ///
    /// @param address the address
    public Side side(InetSocketAddress address) {
        return sides.get(address.getAddress());
    }
}

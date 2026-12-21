package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;

import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/// The scenario of [ReceiverStartedAfterCloseTest], run inside the class loader that holds the instrumented agent.
public final class ReceiverAfterCloseScenario {
    private ReceiverAfterCloseScenario() {
    }

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// {@return the receiver calls that started after close() returned, or -1 when no delivery was paused}
    ///
    /// @param stun whether the deliveries are STUN messages the agent does not handle, which go to the STUN receiver,
    ///             instead of application datagrams
    public static int run(boolean stun) throws Exception {
        var network = new MemoryNetworkStack.Network();
        var closeReturned = new AtomicBoolean();
        var callsAfterClose = new AtomicInteger();
        var first = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .tcpCandidates(false).role(IceRole.CONTROLLING);
        var second = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.2"))))
                .tcpCandidates(false).role(IceRole.CONTROLLED)
                .receiver((packet, arrival) -> {
                    if (closeReturned.get()) {
                        callsAfterClose.incrementAndGet();
                    }
                })
                .stunReceiver((message, source, arrival) -> {
                    if (closeReturned.get()) {
                        callsAfterClose.incrementAndGet();
                    }
                });
        // an indication of a method the agent does not handle, sent as data, reaches the STUN receiver
        var indication = StunMessage.indication(StunMethod.of(0x0C1), List.of()).encode(false);
        var bytes = new byte[indication.remaining()];
        indication.get(bytes);
        try (var peers = new IceTestPeers(first, second, _ -> true, _ -> true)) {
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(10));
            ReceiverAfterCloseDeliveryHook.ARMED.set(true);
            var reached = ReceiverAfterCloseDeliveryHook.REACHED;
            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (reached.getCount() > 0 && System.nanoTime() < deadline) {
                peers.first.send(ByteBuffer.wrap(stun ? bytes : new byte[]{(byte) 0x80, 0x60, 0, 1}));
                reached.await(50, TimeUnit.MILLISECONDS);
            }
            if (reached.getCount() > 0) {
                ReceiverAfterCloseDeliveryHook.ARMED.set(false);
                return -1;
            }
            // a close that waits for the paused delivery may: the pause is released after two seconds either way
            var closer = Thread.ofVirtual().start(() -> {
                peers.second.close();
                closeReturned.set(true);
            });
            closer.join(Duration.ofSeconds(2));
            ReceiverAfterCloseDeliveryHook.RELEASE.countDown();
            closer.join(Duration.ofSeconds(10));
            Thread.sleep(500);
            return callsAfterClose.get();
        }
    }
}

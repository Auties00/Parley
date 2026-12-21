package com.github.auties00.parley.turn;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// Relays one 1200-byte datagram through a TURN allocation to a peer without a channel, as a Send indication, and to
/// a peer with one, as ChannelData: the cost a relayed call pays per packet while its channel binding has not
/// succeeded, against the bound path. The receive cases hand the allocation one 1200-byte datagram from a peer as a
/// Data indication and as ChannelData, with a receiver that, as the SRTP and DTLS layers do, works in place on a
/// writable buffer and copies a read-only one first.
///
/// The server is a loopback responder that answers Allocate, CreatePermission and ChannelBind without
/// authentication and drops relayed data.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class TurnFallbackBenchmark {
    private DatagramChannel server;
    private Thread responder;
    private TurnClient client;
    private TurnAllocation allocation;
    private InetSocketAddress unbound;
    private InetSocketAddress bound;
    private ByteBuffer datagram;
    private ByteBuffer dataIndication;
    private ByteBuffer channelData;
    private long consumed;

    @Setup
    public void setup() throws Exception {
        server = DatagramChannel.open().bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
        responder = Thread.ofPlatform().daemon().start(this::respond);
        var address = (InetSocketAddress) server.getLocalAddress();
        client = TurnClient.connect(new TurnServer("127.0.0.1", address.getPort(), TurnTransport.UDP),
                new TurnCredentials("user", "pass"), Duration.ofSeconds(5));
        allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((peer, data, arrival) -> {
            var packet = data.isReadOnly() || !data.hasArray()
                    ? ByteBuffer.allocate(data.remaining()).put(data.duplicate()).flip() : data;
            consumed += packet.get(packet.limit() - 1);
        }), Duration.ofSeconds(5));
        unbound = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 40000);
        bound = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 40001);
        allocation.createPermission(unbound.getAddress(), Duration.ofSeconds(5));
        var channel = allocation.bindChannel(bound, Duration.ofSeconds(5));
        datagram = ByteBuffer.allocate(1200);
        var indication = StunMessage.indication(StunMethod.DATA, List.of(new StunAttribute.XorPeerAddress(unbound),
                new StunAttribute.Data(ByteBuffer.allocate(1200)))).encode(false);
        dataIndication = ByteBuffer.allocate(indication.remaining()).put(indication).flip();
        channelData = ByteBuffer.allocate(4 + 1200).putShort((short) channel).putShort((short) 1200)
                .position(4 + 1200).flip();
    }

    @TearDown
    public void tearDown() throws IOException {
        client.close();
        server.close();
        responder.interrupt();
    }

    /// Answers every request with success and drops everything else, until the socket closes.
    private void respond() {
        var buffer = ByteBuffer.allocate(2048);
        while (server.isOpen()) {
            try {
                buffer.clear();
                var source = (InetSocketAddress) server.receive(buffer);
                buffer.flip();
                // only requests are answered: a relayed indication or ChannelData is dropped before it is decoded, so
                // the server's own work stays out of the client's allocation per operation
                if (buffer.remaining() < 20 || (buffer.get(0) & 0xC0) != 0 || (buffer.getShort(0) & 0x0110) != 0) {
                    continue;
                }
                var message = StunMessage.decode(buffer);
                if (message.messageClass() != StunClass.REQUEST) {
                    continue;
                }
                var attributes = StunMethod.ALLOCATE.equals(message.method())
                        ? List.<StunAttribute>of(new StunAttribute.XorRelayedAddress(
                                new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50000)),
                        new StunAttribute.Lifetime(Duration.ofMinutes(10)), new StunAttribute.XorMappedAddress(source))
                        : List.<StunAttribute>of();
                server.send(message.successResponse(attributes).encode(true), source);
            } catch (com.github.auties00.parley.stun.StunFormatException | RuntimeException exception) {
                // a datagram that is not a well-formed request is dropped
            } catch (IOException exception) {
                return;
            }
        }
    }

    /// Relays one datagram as a Send indication, the path of a pair whose channel binding failed.
    @Benchmark
    public void sendIndication() throws IOException {
        allocation.send(datagram.clear(), unbound);
    }

    /// Relays one datagram as ChannelData over a bound channel.
    @Benchmark
    public void sendChannelData() throws IOException {
        allocation.send(datagram.clear(), bound);
    }

    /// Receives one datagram as a Data indication, the path of a peer whose channel binding has not succeeded.
    @Benchmark
    public long receiveDataIndication() {
        allocation.onDataIndication(dataIndication.position(0), 0);
        return consumed;
    }

    /// Receives one datagram as ChannelData over a bound channel.
    @Benchmark
    public long receiveChannelData() {
        allocation.onChannelData(channelData.position(0), 0);
        return consumed;
    }
}

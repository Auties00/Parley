package com.github.auties00.parley.turn;

import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.openjdk.jmh.annotations.*;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// Relays one 1200-byte datagram through a TURN allocation over TCP with the accounting of its sender, as the ICE
/// agent does for every datagram of a pair relayed over TCP or TLS: over a bound channel as ChannelData and without
/// one as a Send indication. The accounting is an argument of the send, so the sender allocates nothing per datagram.
///
/// The server is a loopback responder that answers Allocate, CreatePermission and ChannelBind without
/// authentication and reads relayed data to its end without decoding it.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class TurnStreamSendBenchmark implements FrameWriter.Accounting {
    private ServerSocket server;
    private Thread responder;
    private TurnClient client;
    private TurnAllocation allocation;
    private InetSocketAddress unbound;
    private InetSocketAddress bound;
    private ByteBuffer datagram;
    private long written;
    private long discarded;

    @Setup
    public void setup() throws Exception {
        server = new ServerSocket(0, 1, InetAddress.ofLiteral("127.0.0.1"));
        responder = Thread.ofPlatform().daemon().start(this::respond);
        client = TurnClient.connect(new TurnServer("127.0.0.1", server.getLocalPort(), TurnTransport.TCP),
                new TurnCredentials("user", "pass"), Duration.ofSeconds(5));
        allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((peer, data, arrival) -> {
        }), Duration.ofSeconds(5));
        unbound = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 40000);
        bound = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 40001);
        allocation.createPermission(unbound.getAddress(), Duration.ofSeconds(5));
        allocation.bindChannel(bound, Duration.ofSeconds(5));
        datagram = ByteBuffer.allocate(1200);
    }

    @TearDown
    public void tearDown() throws IOException {
        client.close();
        server.close();
        responder.interrupt();
    }

    /// Answers every request of the one connection with success and skips everything else, until it closes.
    private void respond() {
        try (var socket = server.accept()) {
            socket.setTcpNoDelay(true);
            var input = new DataInputStream(socket.getInputStream());
            var frame = new byte[4 + 0x10000];
            while (true) {
                input.readFully(frame, 0, 4);
                var length = ((frame[2] & 0xFF) << 8) | (frame[3] & 0xFF);
                if ((frame[0] & 0xC0) != 0) {
                    // ChannelData, padded to four bytes on a stream
                    input.readFully(frame, 4, (length + 3) & ~3);
                    continue;
                }
                input.readFully(frame, 4, 16 + length);
                // only requests are decoded, so the server's own work stays out of the allocation per operation
                if ((((frame[0] & 0xFF) << 8 | (frame[1] & 0xFF)) & 0x0110) != 0) {
                    continue;
                }
                answer(socket, StunMessage.decode(ByteBuffer.wrap(frame, 0, 20 + length)));
            }
        } catch (IOException | RuntimeException exception) {
            // the connection closed
        }
    }

    /// Writes the success response of one request.
    private static void answer(Socket socket, StunMessage message) throws IOException {
        if (message.messageClass() != StunClass.REQUEST) {
            return;
        }
        var attributes = StunMethod.ALLOCATE.equals(message.method())
                ? List.<StunAttribute>of(new StunAttribute.XorRelayedAddress(
                        new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 50000)),
                new StunAttribute.Lifetime(Duration.ofMinutes(10)),
                new StunAttribute.XorMappedAddress((InetSocketAddress) socket.getRemoteSocketAddress()))
                : List.<StunAttribute>of();
        var response = message.successResponse(attributes).encode(true);
        var bytes = new byte[response.remaining()];
        response.get(bytes);
        socket.getOutputStream().write(bytes);
        socket.getOutputStream().flush();
    }

    @Override
    public void written(int bytes) {
        written += bytes;
    }

    @Override
    public void discarded(int bytes) {
        discarded += bytes;
    }

    /// Relays one accounted datagram as a Send indication, the path of a pair whose channel binding failed.
    @Benchmark
    public void sendIndication() throws IOException {
        allocation.send(datagram.clear(), unbound, this);
    }

    /// Relays one accounted datagram as ChannelData over a bound channel.
    @Benchmark
    public void sendChannelData() throws IOException {
        allocation.send(datagram.clear(), bound, this);
    }
}

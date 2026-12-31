package com.github.auties00.parley.harness.trace.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicLong;

/// An attacker at the address of a remote candidate, who answers every check sent to it with a Binding success of
/// the right transaction id, signed under a key that is not the peer's password, and naming an address of its own as
/// XOR-MAPPED-ADDRESS; written on [StunWire], with no Parley code.
///
/// The success comes from the address the check went to, so it passes the symmetry check of RFC 8445 section
/// 7.2.5.2.1 and only its MESSAGE-INTEGRITY tells it apart from a real answer: an agent that accepted it would make
/// the pair valid, learn a peer-reflexive candidate at the forged address (RFC 8445 section 7.2.5.3.1), and could
/// nominate the pair and send data to the attacker. RFC 8489 section 9.1.3 has it processed as if it was never
/// received. The attacker counts the forged successes it sent and the datagrams other than STUN it received, which an
/// agent sends only on a pair it took for valid.
public final class TraceForger implements AutoCloseable {
    /// The password the forged successes are signed with: no agent's.
    static final String WRONG_PASSWORD = "the-attacker-does-not-know-it";

    private final DatagramEndpoint endpoint;
    private final InetSocketAddress mapped;
    private final AtomicLong forged = new AtomicLong();
    private final AtomicLong data = new AtomicLong();
    private volatile boolean closed;

    /// Starts an attacker.
    ///
    /// @param stack   the attacker's stack, on the public network
    /// @param address the address it listens on, the remote candidate the agents get
    /// @param mapped  the address its successes name as XOR-MAPPED-ADDRESS
    /// @throws IOException if the address cannot be bound
    public TraceForger(MemoryNetworkStack stack, InetSocketAddress address, InetSocketAddress mapped)
            throws IOException {
        this.mapped = mapped;
        this.endpoint = stack.bindUdp(address);
        Thread.ofVirtual().name("trace-forger-" + address.getPort()).start(this::serve);
    }

    /// {@return the address the attacker listens on}
    public InetSocketAddress address() {
        return endpoint.localAddress();
    }

    /// {@return the address its successes name}
    public InetSocketAddress mapped() {
        return mapped;
    }

    /// {@return how many forged successes it sent}
    public long forged() {
        return forged.get();
    }

    /// {@return how many datagrams other than STUN it received}
    public long data() {
        return data.get();
    }

    private void serve() {
        var buffer = ByteBuffer.allocate(0x10000);
        var key = StunWire.shortTermKey(WRONG_PASSWORD);
        while (!closed) {
            InetSocketAddress source;
            try {
                buffer.clear();
                source = endpoint.receive(buffer);
            } catch (IOException exception) {
                return;
            }
            buffer.flip();
            var datagram = new byte[buffer.remaining()];
            buffer.get(datagram);
            if (!StunWire.isStunRange(datagram)) {
                if (datagram.length > 0 && !StunWire.isChannelRange(datagram)) {
                    data.incrementAndGet();
                }
                continue;
            }
            try {
                var message = StunWire.decode(datagram);
                if (message.messageClass() != StunWire.REQUEST || message.method() != StunWire.BINDING) {
                    continue;
                }
                var success = new StunWire.Writer(StunWire.SUCCESS, StunWire.BINDING, message.transactionId())
                        .xor(StunWire.XOR_MAPPED_ADDRESS, mapped).encode(key);
                endpoint.send(ByteBuffer.wrap(success), source);
                forged.incrementAndGet();
            } catch (StunWire.Malformed | IOException | RuntimeException ignored) {
                // what the attacker cannot read or answer it drops
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        endpoint.close();
    }
}

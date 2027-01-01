package com.github.auties00.parley.harness.trace.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/// An attacker on the path between two ICE agents, who reads the USERNAME of their checks off the wire (it is
/// plaintext) and sends an agent Binding requests as its peer would, with that USERNAME, a PRIORITY, the peer's role
/// attribute and USE-CANDIDATE, but signed under a key that is not the agent's password, from an address of its own;
/// written on [StunWire], with no Parley code.
///
/// Only MESSAGE-INTEGRITY tells such a request apart from a real check. An agent that accepted it would answer it with
/// a success, learn a peer-reflexive remote candidate at the attacker's address (RFC 8445 section 7.3.1.3), send a
/// triggered check there (section 7.3.1.4) and, as the controlled agent, could nominate the pair it forms (section
/// 7.3.1.5). RFC 8489 section 9.1.3 has the agent answer a request whose MESSAGE-INTEGRITY does not verify with a 401,
/// or a malformed one with a 400, and RFC 8445 section 7.3 process nothing else of it. The attacker counts the
/// requests it sent and everything that came back: successes, errors by code, requests (a triggered check, or any
/// check to its address) and datagrams other than STUN.
public final class TraceRequestForger implements AutoCloseable {
    /// The password the forged requests are signed with: no agent's.
    static final String WRONG_PASSWORD = "the-impostor-does-not-know-it";

    /// The PRIORITY of the forged requests, a peer-reflexive priority of RFC 8445 section 5.1.2.2's recommended type
    /// preference 110, above any the agents signal, so a learned candidate would be checked first.
    static final long PRIORITY = 110L << 24 | 0xFFFF00L | 0xFF;

    private final DatagramEndpoint endpoint;
    private final Set<String> transactions = ConcurrentHashMap.newKeySet();
    private final AtomicLong sent = new AtomicLong();
    private final AtomicLong successes = new AtomicLong();
    private final AtomicLong refusals = new AtomicLong();
    private final AtomicLong requests = new AtomicLong();
    private final AtomicLong data = new AtomicLong();
    private final List<Integer> otherErrors = new ArrayList<>();
    private volatile boolean closed;

    /// Starts an attacker.
    ///
    /// @param stack   the attacker's stack, on the public network
    /// @param address the address it sends from and listens on
    /// @throws IOException if the address cannot be bound
    public TraceRequestForger(MemoryNetworkStack stack, InetSocketAddress address) throws IOException {
        this.endpoint = stack.bindUdp(address);
        Thread.ofVirtual().name("trace-request-forger-" + address.getPort()).start(this::serve);
    }

    /// {@return the address the attacker sends from}
    public InetSocketAddress address() {
        return endpoint.localAddress();
    }

    /// Sends one forged check.
    ///
    /// @param target     the agent's address, where the peer's checks go
    /// @param username   the USERNAME of the peer's checks, `RFRAG:LFRAG`
    /// @param role       the peer's role, `controlling` or `controlled`; a controlling one adds USE-CANDIDATE
    /// @param tieBreaker the tie-breaker, eight bytes as hex
    /// @param sequence   a number that makes the transaction id unique among this attacker's
    public void forge(InetSocketAddress target, String username, String role, String tieBreaker, int sequence) {
        var transaction = new byte[12];
        var port = address().getPort();
        transaction[0] = (byte) 0x1F;
        transaction[1] = (byte) (port >> 8);
        transaction[2] = (byte) port;
        for (var index = 3; index < 12; index++) {
            transaction[index] = (byte) (sequence >> (8 * ((index - 3) % 4)) ^ index * 29);
        }
        var controlling = role.equals("controlling");
        var writer = new StunWire.Writer(StunWire.REQUEST, StunWire.BINDING, transaction)
                .text(StunWire.USERNAME, username).u32(StunWire.PRIORITY, PRIORITY)
                .add(controlling ? StunWire.ICE_CONTROLLING : StunWire.ICE_CONTROLLED, HexFormat.of()
                        .parseHex(tieBreaker));
        if (controlling) {
            writer.add(StunWire.USE_CANDIDATE, new byte[0]);
        }
        var request = writer.encode(StunWire.shortTermKey(WRONG_PASSWORD));
        transactions.add(HexFormat.of().formatHex(transaction));
        try {
            endpoint.send(ByteBuffer.wrap(request), target);
            sent.incrementAndGet();
        } catch (IOException ignored) {
            // a closed attacker sends nothing
        }
    }

    /// {@return how many forged requests it sent}
    public long sent() {
        return sent.get();
    }

    /// {@return how many successes answered its requests}
    public long successes() {
        return successes.get();
    }

    /// {@return how many 400 or 401 errors answered its requests}
    public long refusals() {
        return refusals.get();
    }

    /// {@return the codes of the other errors that answered its requests}
    public synchronized List<Integer> otherErrors() {
        return List.copyOf(otherErrors);
    }

    /// {@return how many Binding requests reached it: checks an agent sent to its address}
    public long requests() {
        return requests.get();
    }

    /// {@return how many datagrams other than STUN reached it}
    public long data() {
        return data.get();
    }

    private void serve() {
        var buffer = ByteBuffer.allocate(0x10000);
        while (!closed) {
            try {
                buffer.clear();
                endpoint.receive(buffer);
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
                if (message.method() != StunWire.BINDING) {
                    continue;
                }
                switch (message.messageClass()) {
                    case StunWire.REQUEST -> requests.incrementAndGet();
                    case StunWire.SUCCESS -> {
                        if (transactions.contains(message.transaction())) {
                            successes.incrementAndGet();
                        }
                    }
                    case StunWire.ERROR -> {
                        if (!transactions.contains(message.transaction())) {
                            continue;
                        }
                        var code = message.errorCode();
                        if (code == 400 || code == 401) {
                            refusals.incrementAndGet();
                        } else {
                            synchronized (this) {
                                otherErrors.add(code);
                            }
                        }
                    }
                    default -> {
                    }
                }
            } catch (StunWire.Malformed | RuntimeException ignored) {
                // what the attacker cannot read it drops
            }
        }
    }

    @Override
    public void close() {
        closed = true;
        endpoint.close();
    }
}

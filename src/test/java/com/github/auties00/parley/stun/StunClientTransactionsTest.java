package com.github.auties00.parley.stun;

import com.github.auties00.parley.net.MonotonicClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers client transactions (retransmission over UDP, a single send over a reliable transport, authentication of
/// responses), the RFC 8489 schedule arithmetic, and `stun:` URIs.
@DisplayName("STUN client transactions")
class StunClientTransactionsTest {
    private static final StunRetransmission FAST = new StunRetransmission(Duration.ofMillis(10), 4, 2, false);

    @Test
    @DisplayName("retransmits an unanswered request Rc times and then times out")
    void retransmitsAndTimesOut() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var sends = new AtomicInteger();
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        assertThrows(StunTimeoutException.class, () -> transactions.execute(request, sends::incrementAndGet, FAST, _ -> true));
        assertEquals(4, sends.get());
        assertFalse(transactions.isPending(request.transactionId()));
    }

    @Test
    @DisplayName("returns the response that answers a transmission")
    void answers() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var sends = new AtomicInteger();
        var response = transactions.execute(request, () -> {
            if (sends.incrementAndGet() == 2) {
                var reply = request.successResponse(List.of(new StunAttribute.Software("server")));
                Thread.ofVirtual().start(() -> {
                    try {
                        transactions.complete(StunMessage.decode(reply.encode(true)));
                    } catch (StunFormatException exception) {
                        throw new AssertionError(exception);
                    }
                });
            }
        }, FAST, _ -> true);
        assertTrue(response.isSuccess());
        assertEquals("server", response.message().attribute(StunAttribute.Software.class).orElseThrow().value());
        assertTrue(response.transmissions() >= 2);
    }

    @Test
    @DisplayName("keeps retransmitting past an unauthentic response over UDP and reports the integrity failure")
    void unauthenticUdp() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var sends = new AtomicInteger();
        var key = StunKey.shortTerm("right");
        assertThrows(StunIntegrityException.class, () -> transactions.execute(request, () -> {
            sends.incrementAndGet();
            var forged = request.successResponse(List.of()).encode(StunKey.shortTerm("wrong"), StunIntegrity.HMAC_SHA1, true);
            try {
                transactions.complete(StunMessage.decode(forged));
            } catch (StunFormatException exception) {
                throw new AssertionError(exception);
            }
        }, FAST, message -> message.verifyIntegrity(key)));
        assertEquals(4, sends.get());
    }

    @Test
    @DisplayName("sends once over a reliable transport and fails at the first unauthentic response")
    void reliable() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var sends = new AtomicInteger();
        assertThrows(StunIntegrityException.class, () -> transactions.execute(request, () -> {
            sends.incrementAndGet();
            Thread.ofVirtual().start(() -> {
                try {
                    transactions.complete(StunMessage.decode(request.successResponse(List.of()).encode(true)));
                } catch (StunFormatException exception) {
                    throw new AssertionError(exception);
                }
            });
        }, StunRetransmission.ofReliable(Duration.ofSeconds(5)), _ -> false));
        assertEquals(1, sends.get());
    }

    @Test
    @DisplayName("fails at once over UDP when an authentic response carries an unknown comprehension-required attribute")
    void unknownAttributeResponse() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var sends = new AtomicInteger();
        var key = StunKey.shortTerm("right");
        var started = System.nanoTime();
        var failure = assertThrows(StunUnknownAttributeException.class, () -> transactions.execute(request, () -> {
            sends.incrementAndGet();
            var reply = request.successResponse(List.of(new StunAttribute.Unknown(0x0777, java.nio.ByteBuffer.allocate(4))))
                    .encode(key, StunIntegrity.HMAC_SHA1, true);
            Thread.ofVirtual().start(() -> {
                try {
                    transactions.complete(StunMessage.decode(reply));
                } catch (StunFormatException exception) {
                    throw new AssertionError(exception);
                }
            });
        }, StunRetransmission.UDP, message -> message.verifyIntegrity(key)));
        assertEquals(1, sends.get());
        assertEquals(List.of(0x0777), failure.types());
        assertTrue(failure.getMessage().contains("0x0777"), failure.getMessage());
        assertTrue(System.nanoTime() - started < Duration.ofSeconds(4).toNanos(), "no retransmission wait");
        assertFalse(transactions.isPending(request.transactionId()));
    }

    @Test
    @DisplayName("fails at once with the unknown attributes when an authentic error response carries one")
    void unknownAttributeErrorResponse() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var failure = assertThrows(StunUnknownAttributeException.class, () -> transactions.execute(request, () -> {
            var reply = request.errorResponse(400, "Bad Request",
                    List.of(new StunAttribute.Unknown(0x0030, java.nio.ByteBuffer.allocate(4))));
            try {
                transactions.complete(StunMessage.decode(reply.encode(true)));
            } catch (StunFormatException exception) {
                throw new AssertionError(exception);
            }
        }, StunRetransmission.ofReliable(Duration.ofSeconds(5)), _ -> true));
        assertEquals(List.of(0x0030), failure.types());
    }

    @Test
    @DisplayName("keeps retransmitting past an unauthentic response with an unknown comprehension-required attribute over UDP")
    void unknownAttributeForged() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var sends = new AtomicInteger();
        var key = StunKey.shortTerm("right");
        assertThrows(StunIntegrityException.class, () -> transactions.execute(request, () -> {
            sends.incrementAndGet();
            var forged = request.successResponse(List.of(new StunAttribute.Unknown(0x0777, java.nio.ByteBuffer.allocate(4))))
                    .encode(StunKey.shortTerm("wrong"), StunIntegrity.HMAC_SHA1, true);
            try {
                transactions.complete(StunMessage.decode(forged));
            } catch (StunFormatException exception) {
                throw new AssertionError(exception);
            }
        }, FAST, message -> message.verifyIntegrity(key)));
        assertEquals(4, sends.get());
    }

    @Test
    @DisplayName("fails waiting transactions when closed")
    void close() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        var failure = new IOException[1];
        var waiter = Thread.ofVirtual().start(() -> {
            try {
                transactions.execute(request, () -> {
                }, StunRetransmission.ofReliable(Duration.ofSeconds(30)), _ -> true);
            } catch (IOException exception) {
                failure[0] = exception;
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        while (!transactions.isPending(request.transactionId())) {
            Thread.onSpinWait();
        }
        transactions.close();
        waiter.join(Duration.ofSeconds(5));
        assertTrue(failure[0] != null);
        assertThrows(IOException.class, () -> transactions.execute(StunMessage.request(StunMethod.BINDING, List.of()), () -> {
        }, FAST, _ -> true));
    }

    @Test
    @DisplayName("follows the RFC 8489 section 6.2.1 schedule: sends at 0, 500, 1500 ... 31500 ms, fails at 39500 ms")
    void rfcSchedule() {
        var schedule = StunRetransmission.UDP;
        var sendTimes = new long[schedule.maxTransmissions()];
        var elapsed = 0L;
        for (var i = 0; i < schedule.maxTransmissions(); i++) {
            sendTimes[i] = elapsed;
            elapsed += schedule.waitAfter(i).toMillis();
        }
        assertEquals(List.of(0L, 500L, 1500L, 3500L, 7500L, 15500L, 31500L), java.util.Arrays.stream(sendTimes).boxed().toList());
        assertEquals(39_500, schedule.totalTimeout().toMillis());
        assertEquals(39_500, StunRetransmission.RELIABLE.totalTimeout().toMillis());
    }

    @Test
    @DisplayName("truncates a schedule to a total time")
    void truncation() {
        var truncated = StunRetransmission.UDP.truncatedTo(Duration.ofSeconds(5));
        assertTrue(truncated.totalTimeout().compareTo(Duration.ofSeconds(5)) <= 0);
        assertEquals(4, truncated.maxTransmissions());
        assertEquals(StunRetransmission.UDP, StunRetransmission.UDP.truncatedTo(Duration.ofMinutes(1)));
        assertEquals(1, StunRetransmission.UDP.truncatedTo(Duration.ofMillis(100)).maxTransmissions());
        // a one-second budget (the TURN close timeout) still retransmits at 500 ms and waits until the budget ends
        var second = StunRetransmission.UDP.truncatedTo(Duration.ofSeconds(1));
        assertEquals(2, second.maxTransmissions());
        assertEquals(Duration.ofSeconds(1), second.totalTimeout());
        var underSecond = StunRetransmission.UDP.truncatedTo(Duration.ofSeconds(1).minusNanos(5_000));
        assertEquals(2, underSecond.maxTransmissions());
        assertTrue(underSecond.totalTimeout().compareTo(Duration.ofMillis(999)) > 0);
        assertTrue(underSecond.totalTimeout().compareTo(Duration.ofSeconds(1).minusNanos(5_000)) <= 0);
        // a budget just under the full schedule keeps all seven transmissions
        var almostFull = StunRetransmission.UDP.truncatedTo(Duration.ofMillis(39_499));
        assertEquals(7, almostFull.maxTransmissions());
        assertTrue(almostFull.totalTimeout().compareTo(Duration.ofMillis(39_000)) >= 0);
        assertEquals(Duration.ofSeconds(2), StunRetransmission.RELIABLE.truncatedTo(Duration.ofSeconds(2)).totalTimeout());
    }

    @Test
    @DisplayName("parses stun: and stuns: URIs per RFC 7064")
    void stunUris() {
        assertEquals(new StunServer("stun.example.org", 3478, false), StunServer.parse(URI.create("stun:stun.example.org")));
        assertEquals(new StunServer("192.0.2.1", 19302, false), StunServer.parse(URI.create("stun:192.0.2.1:19302")));
        assertEquals(new StunServer("2001:db8::1", 3478, false), StunServer.parse(URI.create("stun:[2001:db8::1]:3478")));
        assertEquals(new StunServer("stun.example.org", 5349, true), StunServer.parse(URI.create("stuns:stun.example.org")));
        assertEquals(URI.create("stun:[2001:db8::1]:3478"), new StunServer("2001:db8::1", 3478, false).toUri());
        assertThrows(IllegalArgumentException.class, () -> StunServer.parse(URI.create("turn:example.org")));
        assertThrows(IllegalArgumentException.class, () -> StunServer.parse(URI.create("stun:example.org:99999")));
        assertThrows(IllegalArgumentException.class, () -> StunServer.parse(URI.create("stun:example.org?transport=udp")));
    }

    @Test
    @DisplayName("fails a transaction that starts while close() runs instead of letting it wait out its schedule")
    void closeRacingExecute() throws Exception {
        var schedule = StunRetransmission.ofReliable(Duration.ofSeconds(30));
        for (var round = 0; round < 5_000; round++) {
            var transactions = new StunClientTransactions(MonotonicClock.system());
            var closing = new java.util.concurrent.atomic.AtomicBoolean();
            var running = new java.util.concurrent.CountDownLatch(1);
            // the runner starts transaction after transaction, each failing at once while the table is open, until
            // close() starts: a transaction it registers then waits for a response that never comes, unless close()
            // or execute() itself notices the close
            var runner = Thread.ofPlatform().start(() -> {
                running.countDown();
                while (true) {
                    try {
                        transactions.execute(StunMessage.request(StunMethod.BINDING, List.of()), () -> {
                            if (!closing.get()) {
                                throw new IOException("not yet");
                            }
                        }, schedule, _ -> true);
                        return;
                    } catch (IOException exception) {
                        if (closing.get() && !"not yet".equals(exception.getMessage())) {
                            return;
                        }
                    } catch (InterruptedException exception) {
                        return;
                    }
                }
            });
            running.await();
            var spinUntil = System.nanoTime() + (round % 20) * 1_000L;
            while (System.nanoTime() < spinUntil) {
                Thread.onSpinWait();
            }
            closing.set(true);
            transactions.close();
            // join's own verdict: it reads the thread state, which turns TERMINATED a moment before isAlive() turns
            // false, so isAlive() right after a join that returned on a terminated thread could still be true
            var stuck = !runner.join(Duration.ofSeconds(2));
            runner.interrupt();
            assertFalse(stuck, "a transaction outlived close() in round " + round);
        }
    }
}

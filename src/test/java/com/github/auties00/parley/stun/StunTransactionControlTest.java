package com.github.auties00.parley.stun;

import com.github.auties00.parley.net.MonotonicClock;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the control a caller has over its transactions: its own transaction ids, fixed and unbounded schedules,
/// replacing a running request, cancelling it, and the method a response must repeat. A transaction runs on a virtual
/// thread of the test; the test answers it by calling [StunClientTransactions#complete(StunMessage)] itself.
@DisplayName("STUN client transaction control")
@Timeout(30)
class StunTransactionControlTest {
    @Test
    @DisplayName("runs a request under the transaction id the caller chose")
    void callerChosenId() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var id = new StunTransactionId(1, 2);
        var request = StunMessage.request(StunMethod.of(0x200), id, List.of());
        var response = transactions.execute(request, sent -> {
            assertEquals(id, sent.transactionId());
            answer(transactions, sent);
        }, StunRetransmissionSchedule.fixed(Duration.ofSeconds(5), 1), _ -> true);
        assertEquals(id, response.message().transactionId());
        assertEquals(1, response.transmissions());
    }

    @Test
    @DisplayName("sends a fixed schedule's transmissions under one id, then times out")
    void fixedTimesOut() {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var sent = new CopyOnWriteArrayList<StunTransactionId>();
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        assertThrows(StunTimeoutException.class, () -> transactions.execute(request,
                message -> sent.add(message.transactionId()),
                StunRetransmissionSchedule.fixed(Duration.ofMillis(10), 3), _ -> true));
        assertEquals(List.of(request.transactionId(), request.transactionId(), request.transactionId()), sent);
    }

    @Test
    @DisplayName("matches a response only when it repeats the request's method")
    void methodMustMatch() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.REFRESH, List.of());
        var unmatched = new AtomicReference<Boolean>();
        var response = transactions.execute(request, sent -> {
            var other = StunMessage.of(StunClass.SUCCESS_RESPONSE, StunMethod.ALLOCATE, sent.transactionId(), List.of());
            unmatched.set(transactions.complete(decode(other)));
            answer(transactions, sent);
        }, StunRetransmissionSchedule.fixed(Duration.ofSeconds(5), 1), _ -> true);
        assertFalse(unmatched.get());
        assertEquals(StunMethod.REFRESH, response.message().method());
    }

    @Test
    @DisplayName("keeps an unbounded request going until a response, past any RFC schedule's transmission count")
    void unbounded() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.of(0x003), List.of());
        var sends = new AtomicInteger();
        var response = transactions.execute(request, sent -> {
            if (sends.incrementAndGet() == 12) {
                answer(transactions, sent);
            }
        }, StunRetransmissionSchedule.unbounded(Duration.ofMillis(2)), _ -> true);
        assertEquals(12, response.transmissions());
    }

    @Test
    @DisplayName("ends a running transaction when cancelled, and matches no response to it afterwards")
    void cancel() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var request = StunMessage.request(StunMethod.of(0x003), List.of());
        var failure = new AtomicReference<Throwable>();
        var running = run(() -> transactions.execute(request, _ -> {
        }, StunRetransmissionSchedule.unbounded(Duration.ofMillis(5)), _ -> true), failure);
        awaitPending(transactions, request.transactionId());
        assertTrue(transactions.cancel(request.transactionId()));
        running.join(Duration.ofSeconds(5));
        assertInstanceOf(StunCancelledException.class, failure.get());
        assertFalse(transactions.isPending(request.transactionId()));
        assertFalse(transactions.cancel(request.transactionId()));
        assertFalse(transactions.complete(decode(request.successResponse(List.of()))));
    }

    @Test
    @DisplayName("replaces a running request: transmits the new one at once, restarts the schedule, ignores the old id")
    void supersede() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var first = StunMessage.request(StunMethod.of(0x003), new StunTransactionId(0, 1),
                List.of(new StunAttribute.Software("v1")));
        var second = StunMessage.request(StunMethod.of(0x003), new StunTransactionId(0, 2),
                List.of(new StunAttribute.Software("v2")));
        var sent = new CopyOnWriteArrayList<StunMessage>();
        var secondSent = new CountDownLatch(1);
        var result = new AtomicReference<StunResponse>();
        var failure = new AtomicReference<Throwable>();
        var running = run(() -> result.set(transactions.execute(first, message -> {
            sent.add(message);
            if (message.equals(second)) {
                secondSent.countDown();
            }
        }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(30)), _ -> true)), failure);
        awaitPending(transactions, first.transactionId());
        assertTrue(transactions.supersede(first.transactionId(), second));
        assertTrue(secondSent.await(5, TimeUnit.SECONDS), "the replacement was not transmitted at once");
        assertFalse(transactions.isPending(first.transactionId()));
        assertTrue(transactions.isPending(second.transactionId()));
        assertFalse(transactions.complete(decode(first.successResponse(List.of()))));
        assertFalse(transactions.supersede(first.transactionId(), first));
        assertTrue(transactions.complete(decode(second.successResponse(List.of(new StunAttribute.Software("ok"))))));
        running.join(Duration.ofSeconds(5));
        assertEquals(null, failure.get());
        assertEquals(second.transactionId(), result.get().message().transactionId());
        assertEquals(1, result.get().transmissions());
        assertEquals(List.of(first, second), sent);
        assertFalse(transactions.isPending(second.transactionId()));
    }

    @Test
    @DisplayName("replaces a running request under the same id")
    void supersedeSameId() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var id = new StunTransactionId(7, 7);
        var first = StunMessage.request(StunMethod.of(0x003), id, List.of(new StunAttribute.Software("v1")));
        var second = StunMessage.request(StunMethod.of(0x003), id, List.of(new StunAttribute.Software("v2")));
        var replaced = new CountDownLatch(1);
        var result = new AtomicReference<StunResponse>();
        var failure = new AtomicReference<Throwable>();
        var running = run(() -> result.set(transactions.execute(first, message -> {
            if (message.equals(second)) {
                replaced.countDown();
            }
        }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(30)), _ -> true)), failure);
        awaitPending(transactions, id);
        assertTrue(transactions.supersede(id, second));
        assertTrue(replaced.await(5, TimeUnit.SECONDS));
        assertTrue(transactions.complete(decode(second.successResponse(List.of()))));
        running.join(Duration.ofSeconds(5));
        assertEquals(null, failure.get());
        assertEquals(id, result.get().message().transactionId());
    }

    @Test
    @DisplayName("takes a late response to the old request under the same id as the answer, unless the authenticator tells them apart")
    void supersedeSameIdLateResponse() throws Exception {
        var id = new StunTransactionId(8, 8);
        var first = StunMessage.request(StunMethod.of(0x003), id, List.of(new StunAttribute.Software("v1")));
        var second = StunMessage.request(StunMethod.of(0x003), id, List.of(new StunAttribute.Software("v2")));
        var lateToFirst = first.successResponse(List.of(new StunAttribute.Software("v1")));
        var toSecond = second.successResponse(List.of(new StunAttribute.Software("v2")));

        // a response names its request by id and method only: the late answer to the first ends the transaction
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var result = new AtomicReference<StunResponse>();
        var failure = new AtomicReference<Throwable>();
        var replaced = new CountDownLatch(1);
        var running = run(() -> result.set(transactions.execute(first, message -> {
            if (message.equals(second)) {
                replaced.countDown();
            }
        }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(30)), _ -> true)), failure);
        awaitPending(transactions, id);
        assertTrue(transactions.supersede(id, second));
        assertTrue(replaced.await(5, TimeUnit.SECONDS));
        assertTrue(transactions.complete(decode(lateToFirst)));
        running.join(Duration.ofSeconds(5));
        assertEquals(null, failure.get());
        assertEquals(new StunAttribute.Software("v1"),
                result.get().message().attribute(StunAttribute.Software.class).orElseThrow());

        // an authenticator that reads the version the response echoes waits for the replacement's answer
        var versioned = new StunClientTransactions(MonotonicClock.system());
        var current = new AtomicReference<>("v1");
        var versionedResult = new AtomicReference<StunResponse>();
        var versionedReplaced = new CountDownLatch(1);
        var versionedRunning = run(() -> versionedResult.set(versioned.execute(first, message -> {
            if (message.equals(second)) {
                versionedReplaced.countDown();
            }
        }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(30)), response -> response
                .attribute(StunAttribute.Software.class)
                .map(software -> software.value().equals(current.get()))
                .orElse(false))), failure);
        awaitPending(versioned, id);
        current.set("v2");
        assertTrue(versioned.supersede(id, second));
        assertTrue(versionedReplaced.await(5, TimeUnit.SECONDS));
        assertTrue(versioned.complete(decode(lateToFirst)));
        assertTrue(versioned.isPending(id), "the late answer to the old version is refused");
        assertTrue(versioned.complete(decode(toSecond)));
        versionedRunning.join(Duration.ofSeconds(5));
        assertEquals(null, failure.get());
        assertEquals(new StunAttribute.Software("v2"),
                versionedResult.get().message().attribute(StunAttribute.Software.class).orElseThrow());
    }

    @Test
    @DisplayName("refuses a replacement whose id another transaction holds, and one that is not a request")
    void supersedeRefused() throws Exception {
        var transactions = new StunClientTransactions(MonotonicClock.system());
        var first = StunMessage.request(StunMethod.of(0x003), List.of());
        var other = StunMessage.request(StunMethod.of(0x003), List.of());
        var failure = new AtomicReference<Throwable>();
        var runningFirst = run(() -> transactions.execute(first, _ -> {
        }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(30)), _ -> true), failure);
        var runningOther = run(() -> transactions.execute(other, _ -> {
        }, StunRetransmissionSchedule.unbounded(Duration.ofSeconds(30)), _ -> true), failure);
        awaitPending(transactions, first.transactionId());
        awaitPending(transactions, other.transactionId());
        assertThrows(IllegalArgumentException.class, () -> transactions.supersede(first.transactionId(), other));
        assertThrows(IllegalArgumentException.class,
                () -> transactions.supersede(first.transactionId(), first.successResponse(List.of())));
        assertFalse(transactions.supersede(new StunTransactionId(9, 9), StunMessage.request(StunMethod.BINDING, List.of())));
        assertTrue(transactions.isPending(first.transactionId()));
        transactions.close();
        runningFirst.join(Duration.ofSeconds(5));
        runningOther.join(Duration.ofSeconds(5));
    }

    /// Answers `request` with a success response on a thread of its own, as a reading thread would.
    private static void answer(StunClientTransactions transactions, StunMessage request) {
        var reply = decode(request.successResponse(List.of()));
        Thread.ofVirtual().start(() -> transactions.complete(reply));
    }

    /// {@return `message` encoded and decoded, as a reading thread receives it}
    private static StunMessage decode(StunMessage message) {
        try {
            return StunMessage.decode(message.encode(true));
        } catch (StunFormatException exception) {
            throw new AssertionError(exception);
        }
    }

    /// Waits until a transaction with `id` is outstanding.
    private static void awaitPending(StunClientTransactions transactions, StunTransactionId id) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        while (!transactions.isPending(id)) {
            assertTrue(System.nanoTime() < deadline, "the transaction never started");
            Thread.sleep(1);
        }
    }

    /// {@return a started virtual thread running `body`, recording what it throws into `failure`}
    private static Thread run(Body body, AtomicReference<Throwable> failure) {
        return Thread.ofVirtual().start(() -> {
            try {
                body.run();
            } catch (Throwable throwable) {
                failure.compareAndSet(null, throwable);
            }
        });
    }

    /// A body that may throw.
    @FunctionalInterface
    private interface Body {
        void run() throws Exception;
    }
}

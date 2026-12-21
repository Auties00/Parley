package com.github.auties00.parley.stun;

import com.github.auties00.parley.net.MonotonicClock;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;

/// The STUN client transactions outstanding on one transport, matched to their responses by transaction id and
/// method.
///
/// A thread runs a transaction with
/// [#execute(StunMessage,Transmitter,StunRetransmissionSchedule,Predicate)], which sends the request through a
/// [Transmitter], sends it again as its [StunRetransmissionSchedule] says and blocks until a response arrives or the
/// schedule gives up. The transport's reading thread hands every response it receives to [#complete(StunMessage)],
/// which wakes the matching transaction. The transaction id is the request's own: random for a request built with
/// [StunMessage#request(StunMethod,java.util.List)], or one the caller chose with
/// [StunMessage#request(StunMethod,StunTransactionId,java.util.List)].
///
/// A response matches a transaction when it carries the transaction id of the transaction's current request and the
/// same method, since RFC 8489 has a response repeat its request's method. It is accepted only when it passes the
/// transaction's authenticator (typically [StunMessage#verifyIntegrity(StunKey)]), as RFC 8489 section 9.2.5
/// requires. A response that fails it over an unreliable transport is dropped and the retransmissions continue, since
/// it may be forged; over a reliable transport it ends the transaction with a [StunIntegrityException]. An authentic
/// response that carries a comprehension-required attribute the response's [StunDialect] does not understand ends
/// the transaction at once, over any transport, with a [StunUnknownAttributeException] (RFC 8489 sections 7.3.3 and
/// 7.3.4).
///
/// A transaction that keeps a request alive, such as a subscription resent every second under one id until its peer
/// acknowledges it, runs on [StunRetransmissionSchedule#unbounded(java.time.Duration)];
/// [#supersede(StunTransactionId,StunMessage)] replaces its request when the content changes, and
/// [#cancel(StunTransactionId)] ends it.
///
/// {@snippet lang = java :
/// var transactions = new StunClientTransactions(MonotonicClock.system());
/// // on the reader thread: if (StunMessage.isStun(packet)) transactions.complete(StunMessage.decode(packet));
/// var request = StunMessage.request(StunMethod.BINDING, List.of());
/// var datagram = request.encode(true);
/// var response = transactions.execute(request,
///         _ -> endpoint.send(datagram.duplicate(), server),
///         StunRetransmission.UDP,
///         _ -> true);
/// }
///
/// # Threading
///
/// Safe for use by several threads at once; each transaction blocks only the thread that runs it, which is also the
/// thread its [Transmitter] runs on.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public final class StunClientTransactions implements AutoCloseable {
    /// The outstanding transactions by the transaction id of their current request.
    private final Map<StunTransactionId, Pending> pending = new ConcurrentHashMap<>();

    /// The clock round-trip times are measured with.
    private final MonotonicClock clock;

    /// Whether [#close()] ran.
    private volatile boolean closed;

    /// Creates an empty transaction table.
    ///
    /// @param clock the clock round-trip times are measured with
    public StunClientTransactions(MonotonicClock clock) {
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
    }

    /// Runs a client transaction and returns its response.
    ///
    /// The request is transmitted at once and then as `schedule` says, blocking the calling thread until a response
    /// passes `authenticator` or the schedule gives up. The response may be a success or an error; the caller
    /// inspects it. The transaction ends either way: a response that arrives later is not matched. When
    /// [#supersede(StunTransactionId,StunMessage)] replaces the request, the replacement is transmitted at once, the
    /// schedule starts again from its first transmission, and a response matching the replacement ends the
    /// transaction: one to the replacement, or, when the replacement keeps the old transaction id, one to an earlier
    /// request too, since the two cannot be told apart.
    ///
    /// @param request       the request, whose transaction id must not be outstanding
    /// @param transmitter   sends the current request once; called for every transmission
    /// @param schedule      the retransmission schedule
    /// @param authenticator accepts a response, called on the reading thread while the response's buffer is valid;
    ///                      `_ -> true` for an unauthenticated request
    /// @return the response
    /// @throws StunTimeoutException          if the schedule gave up without a response
    /// @throws StunIntegrityException        if responses arrived but none passed `authenticator`
    /// @throws StunUnknownAttributeException if a response that passed `authenticator` carried comprehension-required
    ///                                       attributes its dialect does not understand; the transaction ends at that
    ///                                       response, over any transport
    /// @throws StunCancelledException        if [#cancel(StunTransactionId)] ended the transaction
    /// @throws IOException                   if a transmission failed, or the table was closed
    /// @throws InterruptedException          if the calling thread was interrupted while waiting
    /// @throws IllegalArgumentException      if `request` is not a request or its transaction is already outstanding
    public StunResponse execute(StunMessage request, Transmitter transmitter, StunRetransmissionSchedule schedule,
                                Predicate<? super StunMessage> authenticator) throws IOException, InterruptedException {
        Objects.requireNonNull(request, "request cannot be null");
        Objects.requireNonNull(transmitter, "transmitter cannot be null");
        Objects.requireNonNull(schedule, "schedule cannot be null");
        Objects.requireNonNull(authenticator, "authenticator cannot be null");
        if (request.messageClass() != StunClass.REQUEST) {
            throw new IllegalArgumentException("not a request: " + request);
        }
        if (closed) {
            throw new IOException("the STUN transactions are closed");
        }
        var transaction = new Pending(request, schedule.reliable(), authenticator);
        if (pending.putIfAbsent(request.transactionId(), transaction) != null) {
            throw new IllegalArgumentException("transaction already outstanding: " + request.transactionId());
        }
        // close() sets the flag before it aborts what the table holds, so a transaction it missed sees the flag here
        if (closed) {
            pending.remove(request.transactionId());
            throw new IOException("the STUN transactions are closed");
        }
        var current = request;
        var startedAt = clock.nanos();
        try {
            var transmissions = 0;
            var wait = schedule.waitAfterNanos(1);
            while (true) {
                if (wait < 0) {
                    // a replacement that arrived after the last wait is still sent, on a schedule of its own
                    var replacement = transaction.giveUp();
                    if (replacement == null) {
                        break;
                    }
                    current = replacement;
                    transmissions = 0;
                    wait = schedule.waitAfterNanos(1);
                    continue;
                }
                var sentAt = clock.nanos();
                transmitter.transmit(current);
                transmissions++;
                var outcome = transaction.await(wait);
                if (outcome.response() != null) {
                    return new StunResponse(outcome.response(), Duration.ofNanos(Math.max(0, clock.nanos() - sentAt)),
                            transmissions);
                }
                if (outcome.replacement() != null) {
                    current = outcome.replacement();
                    transmissions = 0;
                    wait = schedule.waitAfterNanos(1);
                } else {
                    wait = schedule.waitAfterNanos(transmissions + 1);
                }
            }
            if (transaction.rejected()) {
                throw new StunIntegrityException("every response to " + current.method() + " failed authentication");
            }
            throw new StunTimeoutException(current.method() + " request timed out after "
                    + Duration.ofNanos(Math.max(0, clock.nanos() - startedAt)).toMillis() + " ms");
        } finally {
            pending.remove(transaction.finish(), transaction);
        }
    }

    /// Replaces the request of an outstanding transaction, as a client does when the content of a request it keeps
    /// resending changes.
    ///
    /// The thread running the transaction transmits `newRequest` at once and restarts the schedule. With a new
    /// transaction id, which replaces the old one in the table, a response to the old request that arrives afterwards
    /// matches nothing. The new request may keep the old transaction id instead, as a subscription resent under one
    /// id does; a response names its request only by transaction id and method, so a late response to the old
    /// request then matches the new one and ends the transaction like an answer to it, unless the transaction's
    /// authenticator refuses it. A client that must know which version was acknowledged gives each version an id of
    /// its own, or tells the versions apart in the authenticator, by an attribute the responses echo.
    ///
    /// @param oldId      the transaction id of the transaction's current request
    /// @param newRequest the request that replaces it
    /// @return `true` if the transaction was outstanding with `oldId` and now runs `newRequest`; `false` if no such
    ///         transaction is outstanding, it already got its response, or another call replaced `oldId` first
    /// @throws IllegalArgumentException if `newRequest` is not a request, or its transaction id is another
    ///                                  outstanding transaction's
    public boolean supersede(StunTransactionId oldId, StunMessage newRequest) {
        Objects.requireNonNull(oldId, "oldId cannot be null");
        Objects.requireNonNull(newRequest, "newRequest cannot be null");
        if (newRequest.messageClass() != StunClass.REQUEST) {
            throw new IllegalArgumentException("not a request: " + newRequest);
        }
        var transaction = pending.get(oldId);
        if (transaction == null) {
            return false;
        }
        var newId = newRequest.transactionId();
        var sameId = newId.equals(oldId);
        if (!sameId) {
            var holder = pending.putIfAbsent(newId, transaction);
            if (holder != null) {
                throw new IllegalArgumentException("transaction already outstanding: " + newId);
            }
        }
        if (!transaction.supersede(oldId, newRequest)) {
            if (!sameId) {
                pending.remove(newId, transaction);
            }
            return false;
        }
        if (!sameId) {
            pending.remove(oldId, transaction);
        }
        return true;
    }

    /// Ends an outstanding transaction without a response: its
    /// [#execute(StunMessage,Transmitter,StunRetransmissionSchedule,Predicate)] throws a [StunCancelledException],
    /// and a response that arrives afterwards matches nothing.
    ///
    /// @param transactionId the transaction id of the transaction's current request
    /// @return `true` if the transaction was outstanding and is now cancelled; `false` if no such transaction is
    ///         outstanding or it already got its response
    public boolean cancel(StunTransactionId transactionId) {
        Objects.requireNonNull(transactionId, "transactionId cannot be null");
        var transaction = pending.get(transactionId);
        return transaction != null && transaction.end(transactionId, new StunCancelledException("the "
                + "transaction " + transactionId + " was cancelled"));
    }

    /// Offers a received response to the outstanding transactions.
    ///
    /// Called on the reading thread for every STUN response it decodes. The response is copied when a transaction
    /// accepts it, so the caller's buffer may be reused once the call returns.
    ///
    /// @param response the response
    /// @return `true` if the response matched an outstanding transaction, by transaction id and method, whether or
    ///         not it was accepted; `false` if it matched none or is not a response
    public boolean complete(StunMessage response) {
        Objects.requireNonNull(response, "response cannot be null");
        if (!response.messageClass().isResponse()) {
            return false;
        }
        var transaction = pending.get(response.transactionId());
        return transaction != null && transaction.offer(response);
    }

    /// {@return whether a transaction whose current request has `transactionId` is outstanding}
    ///
    /// @param transactionId the transaction id
    public boolean isPending(StunTransactionId transactionId) {
        return pending.containsKey(transactionId);
    }

    /// Fails every outstanding transaction with an [IOException] and refuses new ones. Calling it again has no
    /// effect.
    @Override
    public void close() {
        closed = true;
        pending.values().forEach(transaction -> transaction.end(null,
                new IOException("the STUN transactions were closed")));
    }

    /// Sends a request of a transaction once.
    ///
    /// Called on the thread that runs the transaction, before each wait of the schedule, so the time it takes delays
    /// the next retransmission.
    @FunctionalInterface
    public interface Transmitter {
        /// Sends the request.
        ///
        /// @param request the transaction's current request: the one given to
        ///                [StunClientTransactions#execute(StunMessage,Transmitter,StunRetransmissionSchedule,Predicate)],
        ///                or the last one [StunClientTransactions#supersede(StunTransactionId,StunMessage)] replaced
        ///                it with
        /// @throws IOException if the request cannot be sent; the transaction fails with it
        void transmit(StunMessage request) throws IOException;
    }

    /// What one wait of a transaction ended with: a response, a replacement request, or neither when it timed out.
    ///
    /// @param response    the accepted response, or `null`
    /// @param replacement the request that replaced the current one, or `null`
    private record Outcome(StunMessage response, StunMessage replacement) {
        /// The outcome of a wait that timed out.
        static final Outcome TIMED_OUT = new Outcome(null, null);
    }

    /// One outstanding transaction.
    private static final class Pending {
        /// The lock guarding the fields below.
        private final ReentrantLock lock = new ReentrantLock();

        /// Signalled when [#response], [#failure] or [#replacement] is set.
        private final Condition done = lock.newCondition();

        /// Whether the transport is reliable.
        private final boolean reliable;

        /// The authenticator of responses.
        private final Predicate<? super StunMessage> authenticator;

        /// The request whose response the transaction waits for; guarded by [#lock].
        private StunMessage request;

        /// A request that replaced [#request] and that the running thread has not taken yet; guarded by [#lock].
        private StunMessage replacement;

        /// The accepted response, owning its bytes; guarded by [#lock].
        private StunMessage response;

        /// The failure that ends the transaction early; guarded by [#lock].
        private IOException failure;

        /// Whether a response was rejected; guarded by [#lock].
        private boolean rejected;

        /// Whether the running thread left the transaction; guarded by [#lock].
        private boolean finished;

        /// Creates a transaction.
        Pending(StunMessage request, boolean reliable, Predicate<? super StunMessage> authenticator) {
            this.request = request;
            this.reliable = reliable;
            this.authenticator = authenticator;
        }

        /// Checks a response and wakes the waiting thread when it is accepted or ends the transaction.
        ///
        /// The unknown-attribute check follows authentication (RFC 8489 section 7.3), so a forged response cannot end
        /// a transaction over an unreliable transport.
        ///
        /// @return whether the response matched the current request by transaction id and method
        boolean offer(StunMessage message) {
            lock.lock();
            try {
                if (!matches(message)) {
                    return false;
                }
                if (response != null || failure != null || finished) {
                    return true;
                }
            } finally {
                lock.unlock();
            }
            var authentic = test(message);
            var unknown = authentic ? message.unknownComprehensionRequired() : List.<Integer>of();
            lock.lock();
            try {
                // a supersede between the two holds of the lock makes the response stale
                if (!matches(message) || response != null || failure != null || finished) {
                    return true;
                }
                if (!unknown.isEmpty()) {
                    failure = new StunUnknownAttributeException("the response to " + message.method()
                            + " carries unknown comprehension-required attributes " + hex(unknown), unknown);
                    done.signalAll();
                } else if (authentic) {
                    response = message.copy();
                    done.signalAll();
                } else {
                    rejected = true;
                    if (reliable) {
                        failure = new StunIntegrityException("the response failed authentication");
                        done.signalAll();
                    }
                }
                return true;
            } finally {
                lock.unlock();
            }
        }

        /// {@return whether a response answers the current request, by transaction id and method}; the caller holds
        /// [#lock]
        private boolean matches(StunMessage message) {
            var current = replacement != null ? replacement : request;
            return current.transactionId().equals(message.transactionId()) && current.method().equals(message.method());
        }

        /// Replaces the current request.
        ///
        /// @return whether the transaction was still waiting on a request with `oldId`
        boolean supersede(StunTransactionId oldId, StunMessage newRequest) {
            lock.lock();
            try {
                var current = replacement != null ? replacement : request;
                if (finished || response != null || failure != null || !current.transactionId().equals(oldId)) {
                    return false;
                }
                replacement = newRequest;
                done.signalAll();
                return true;
            } finally {
                lock.unlock();
            }
        }

        /// Ends the transaction with a failure.
        ///
        /// @param transactionId the id the current request must have, or `null` for any
        /// @return whether the transaction was still waiting and now ends with `failure`
        boolean end(StunTransactionId transactionId, IOException failure) {
            lock.lock();
            try {
                var current = replacement != null ? replacement : request;
                if (finished || response != null || this.failure != null
                        || (transactionId != null && !current.transactionId().equals(transactionId))) {
                    return false;
                }
                this.failure = failure;
                done.signalAll();
                return true;
            } finally {
                lock.unlock();
            }
        }

        /// {@return a request that replaced the current one after the last wait, which the running thread takes, or
        /// `null` when there is none, in which case the transaction ends and nothing replaces it any more}
        StunMessage giveUp() {
            lock.lock();
            try {
                if (replacement == null || failure != null) {
                    finished = true;
                    return null;
                }
                request = replacement;
                replacement = null;
                return request;
            } finally {
                lock.unlock();
            }
        }

        /// {@return whether a response was rejected}
        boolean rejected() {
            lock.lock();
            try {
                return rejected;
            } finally {
                lock.unlock();
            }
        }

        /// Marks the running thread gone, so nothing replaces, cancels or answers the transaction any more.
        ///
        /// @return the transaction id under which the table holds the transaction
        StunTransactionId finish() {
            lock.lock();
            try {
                finished = true;
                // a replacement nobody took was put under its own id, which the caller of supersede left in the table
                if (replacement != null) {
                    return replacement.transactionId();
                }
                return request.transactionId();
            } finally {
                lock.unlock();
            }
        }

        /// {@return `types` as hexadecimal attribute types}
        private static String hex(List<Integer> types) {
            return types.stream().map(type -> String.format("0x%04X", type)).toList().toString();
        }

        /// {@return the authenticator's verdict, `false` when it throws}
        private boolean test(StunMessage message) {
            try {
                return authenticator.test(message);
            } catch (RuntimeException exception) {
                return false;
            }
        }

        /// Waits for a response, a replacement or the end of the transaction.
        ///
        /// @param nanos how long to wait
        /// @return the outcome
        /// @throws IOException          if the transaction ended with a failure
        /// @throws InterruptedException if the thread was interrupted
        Outcome await(long nanos) throws IOException, InterruptedException {
            lock.lock();
            try {
                while (response == null && failure == null && replacement == null && nanos > 0) {
                    nanos = done.awaitNanos(nanos);
                }
                if (failure != null) {
                    throw failure;
                }
                if (response != null) {
                    return new Outcome(response, null);
                }
                if (replacement != null) {
                    request = replacement;
                    replacement = null;
                    return new Outcome(null, request);
                }
                return Outcome.TIMED_OUT;
            } finally {
                lock.unlock();
            }
        }
    }
}

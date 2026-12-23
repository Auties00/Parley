package com.github.auties00.parley.net;

import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/// Runs a stack's unbounded [NetworkStack#resolve(String)] on a thread of its own, so the caller waits for it at
/// most a timeout, and answers an IP literal at once; see [NetworkStack#resolve(String,Duration)].
final class BoundedResolution {
    private BoundedResolution() {
    }

    /// Resolves `hostName` through `stack` within `timeout`.
    ///
    /// An IP literal names its address and needs no lookup: it is returned at once, whatever the timeout, without a
    /// thread and without calling the stack. A lookup that outlives the timeout, or the interrupt of the waiting thread, is abandoned: its thread is
    /// interrupted and its result, whenever it comes, is dropped.
    ///
    /// @throws SocketTimeoutException if the lookup does not end within `timeout`
    /// @throws InterruptedIOException if the calling thread is interrupted while it waits; its interrupt status is
    ///                                set again
    /// @throws IOException            if the lookup fails, or the stack's thread factory refuses the lookup thread
    static List<InetAddress> resolve(NetworkStack stack, String hostName, Duration timeout) throws IOException {
        var nanos = Timeouts.nanos(timeout);
        var literal = literal(hostName);
        if (literal.isPresent()) {
            return List.of(literal.get());
        }
        var lookup = new FutureTask<>(() -> stack.resolve(hostName));
        var thread = ParleyRuntime.roleThreads(stack.threadFactory(), ParleyThreadRole.SHORT_LIVED)
                .newThread(ContextThreads.inherit(lookup));
        if (thread == null) {
            throw new IOException("the thread factory refused the thread resolving " + hostName);
        }
        thread.start();
        try {
            var addresses = lookup.get(nanos, TimeUnit.NANOSECONDS);
            if (addresses == null || addresses.isEmpty()) {
                throw new UnknownHostException(hostName);
            }
            return addresses;
        } catch (TimeoutException exception) {
            lookup.cancel(true);
            throw new SocketTimeoutException(
                    "resolving " + hostName + " timed out after " + TimeUnit.NANOSECONDS.toMillis(nanos) + " ms");
        } catch (InterruptedException exception) {
            lookup.cancel(true);
            Thread.currentThread().interrupt();
            var interrupted = new InterruptedIOException("interrupted while resolving " + hostName);
            interrupted.initCause(exception);
            throw interrupted;
        } catch (ExecutionException exception) {
            switch (exception.getCause()) {
                case IOException failure -> throw failure;
                case RuntimeException failure -> throw failure;
                case Error failure -> throw failure;
                case null, default -> throw new IOException("cannot resolve " + hostName, exception.getCause());
            }
        }
    }

    /// {@return the address `hostName` writes as an IPv4 or IPv6 literal, as [InetAddress#getAllByName(String)]
    /// reads one (bracketed IPv6 and scope ids included); empty for a host name}
    ///
    /// Only a name that starts with a digit or `[`, or holds a `:`, is parsed, so a host name costs no exception.
    static Optional<InetAddress> literal(String hostName) {
        if (hostName.isEmpty()) {
            return Optional.empty();
        }
        var first = hostName.charAt(0);
        if ((first < '0' || first > '9') && first != '[' && hostName.indexOf(':') < 0) {
            return Optional.empty();
        }
        try {
            return Optional.of(InetAddress.ofLiteral(hostName));
        } catch (IllegalArgumentException notLiteral) {
            return Optional.empty();
        }
    }
}

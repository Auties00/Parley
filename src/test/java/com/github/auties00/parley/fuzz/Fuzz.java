package com.github.auties00.parley.fuzz;

import com.github.auties00.parley.dtls.DtlsAlert;
import com.github.auties00.parley.dtls.DtlsException;

import java.util.ConcurrentModificationException;
import java.util.NoSuchElementException;
import java.util.Optional;

/// The contract every fuzz target checks, and the record of the last run on each thread.
///
/// A fuzz target is a Jazzer `@FuzzTest` method taking a `byte[]`, which hands the input to one or more Parley
/// parsers of network bytes through the steps of a [FuzzRun]. Only the checked exception a parser documents for bad
/// input may escape it, and only cleanly: anything else that escapes the target (an unchecked exception, an [Error]
/// such as [OutOfMemoryError] or [StackOverflowError], a checked exception of another family, a failed fact of the
/// output) is a finding, and so is an input slower than the target's time budget (`tools/fuzz/targets.tsv`).
///
/// A rejection is not clean when its cause chain holds a failure that no check of the input throws ([#check]): Parley
/// reports bad input by explicit validation, and in a few places by a narrow catch of the bounds check of a byte or
/// bit reader at the statement that raises it ([IndexOutOfBoundsException], [java.nio.BufferUnderflowException]),
/// so those two are the only internal exceptions a rejection may carry. A [DtlsException] with the
/// `internal_error` alert is not clean either: it is how the DTLS connection reports that its handshake failed
/// internally, and peer bytes alone must never cause one (RFC 5246 section 7.2.2: an internal error is one unrelated
/// to the peer or the correctness of the protocol).
public final class Fuzz {
    private static final ThreadLocal<FuzzRun> LAST = new ThreadLocal<>();

    private static final StackWalker WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    private Fuzz() {
        throw new AssertionError("Fuzz cannot be instantiated");
    }

    /// Starts the run of the calling fuzz target on this thread, named after the calling class and method.
    ///
    /// @return the run, which also becomes [#last()]
    public static FuzzRun start() {
        var caller = WALKER.walk(frames -> frames.skip(1).findFirst()).orElseThrow();
        return start(caller.getDeclaringClass().getSimpleName() + "." + caller.getMethodName());
    }

    /// Starts the run of a target on this thread.
    ///
    /// @param target the name of the target, `Class.method`
    /// @return the run, which also becomes [#last()]
    public static FuzzRun start(String target) {
        var run = new FuzzRun(target);
        LAST.set(run);
        return run;
    }

    /// {@return the last run started on this thread, empty when none was}
    public static Optional<FuzzRun> last() {
        return Optional.ofNullable(LAST.get());
    }

    /// Forgets the last run of this thread.
    public static void clear() {
        LAST.remove();
    }

    /// Fails when a rejection hides an internal failure of the entry point that threw it.
    ///
    /// @param step      the target and step, for the message
    /// @param exception the exception the step threw
    /// @throws AssertionError if the rejection is not clean
    public static void check(String step, Exception exception) {
        if (exception instanceof DtlsException dtls && dtls.alert().filter(DtlsAlert.INTERNAL_ERROR::equals).isPresent()) {
            throw new AssertionError(step + " failed internally on peer bytes: " + exception, exception);
        }
        var depth = 0;
        for (var cause = exception.getCause(); cause != null && depth < 16; cause = cause.getCause(), depth++) {
            if (internalFailure(cause)) {
                throw new AssertionError(step + " hid an internal failure in " + exception, exception);
            }
        }
    }

    /// {@return whether `cause` is a failure no check of the input throws}
    private static boolean internalFailure(Throwable cause) {
        return cause instanceof Error
                || cause instanceof NullPointerException
                || cause instanceof ClassCastException
                || cause instanceof ArrayStoreException
                || cause instanceof NegativeArraySizeException
                || cause instanceof ArithmeticException
                || cause instanceof ConcurrentModificationException
                || cause instanceof NoSuchElementException
                || cause instanceof IllegalStateException
                || cause instanceof IllegalMonitorStateException
                || cause instanceof UnsupportedOperationException;
    }
}

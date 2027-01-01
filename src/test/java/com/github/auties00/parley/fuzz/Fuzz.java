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
/// reports bad input by explicit validation, by the JDK parsers it hands text to ([#JDK_VALIDATORS]: `parseInt`,
/// `URI.create`, `InetAddress.ofLiteral`, `Base64`, `HexFormat`, `Enum.valueOf`), and in places by a catch of the
/// bounds check of a byte or bit reader ([IndexOutOfBoundsException], [java.nio.BufferUnderflowException]), so those
/// are the only internal exceptions a rejection may carry. An [IllegalArgumentException] a JDK method other than those
/// throws (a negative `ArrayList` capacity, a `subList` range, a `ByteBuffer.position` past the limit) is a misuse of
/// the JDK on peer bytes and not clean ([#jdkMisuse(Throwable)]), wherever a parser turns it into a rejection. A
/// [DtlsException] with the `internal_error` alert this side raised is not clean either: it is how the DTLS connection
/// reports that its handshake failed internally, and peer bytes alone must never cause one (RFC 5246 section 7.2.2: an
/// internal error is one unrelated to the peer or the correctness of the protocol). An `internal_error` alert the
/// peer sent ([DtlsException#isRemote()]) is the peer's report of its own failure, which any peer may send and which
/// ends the association like any other fatal alert (RFC 5246 section 7.2), so it is a clean rejection.
///
/// Known gap: four parsers catch [IndexOutOfBoundsException] around a whole parse rather than at the bounds check of
/// their reader, so an out-of-bounds bug inside them is a clean rejection here: `MdnsMessage.decode`,
/// `Vp9Depacketizer`'s descriptor read, `NalUnits` (two catches) and `Obus`. Telling those apart needs the catches
/// narrowed, a change of the product.
public final class Fuzz {
    private static final ThreadLocal<FuzzRun> LAST = new ThreadLocal<>();

    private static final StackWalker WALKER = StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE);

    /// The JDK methods Parley hands peer text to as a check of it, whose [IllegalArgumentException] reports bad input:
    /// the class and method of the JDK frame the Parley frame called, as `class.method`, matched by prefix.
    static final java.util.List<String> JDK_VALIDATORS = java.util.List.of(
            "java.lang.Integer.parse", "java.lang.Integer.valueOf", "java.lang.Integer.decode",
            "java.lang.Long.parse", "java.lang.Long.valueOf", "java.lang.Long.decode",
            "java.lang.Short.parse", "java.lang.Short.valueOf", "java.lang.Byte.parse", "java.lang.Byte.valueOf",
            "java.lang.Double.parse", "java.lang.Double.valueOf", "java.lang.Float.parse", "java.lang.Float.valueOf",
            "java.math.BigInteger.<init>", "java.math.BigDecimal.<init>",
            "java.lang.Enum.valueOf",
            "java.net.URI.create", "java.net.URI.<init>",
            "java.net.InetAddress.ofLiteral", "java.net.Inet4Address.ofLiteral", "java.net.Inet6Address.ofLiteral",
            "java.util.Base64$Decoder.decode",
            "java.util.HexFormat.parseHex", "java.util.HexFormat.fromHexDigit",
            "java.util.UUID.fromString");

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
        if (exception instanceof DtlsException dtls && !dtls.isRemote()
                && dtls.alert().filter(DtlsAlert.INTERNAL_ERROR::equals).isPresent()) {
            throw new AssertionError(step + " failed internally on peer bytes: " + exception, exception);
        }
        var depth = 0;
        for (var cause = exception.getCause(); cause != null && depth < 16; cause = cause.getCause(), depth++) {
            if (internalFailure(cause)) {
                throw new AssertionError(step + " hid an internal failure in " + exception, exception);
            }
        }
    }

    /// Fails when `rejection`, an exception a parser caught and turned into a rejection by its result (an invalid
    /// attribute, an empty optional), is one no check of the input throws.
    ///
    /// @param step      the target and step, for the message
    /// @param rejection the exception the parser caught
    /// @throws AssertionError if the rejection is not clean
    public static void checkCaught(String step, Throwable rejection) {
        for (var cause = rejection; cause != null; cause = cause.getCause()) {
            if (internalFailure(cause)) {
                throw new AssertionError(step + " turned an internal failure into a rejection: " + cause, cause);
            }
        }
    }

    /// {@return whether `exception` is an [IllegalArgumentException] a JDK method threw when Parley called it with
    /// arguments of its own making, rather than a check of the input: thrown by JDK code that a Parley frame called
    /// directly, and the called method is none of [#JDK_VALIDATORS]}
    static boolean jdkMisuse(Throwable exception) {
        if (!(exception instanceof IllegalArgumentException)) {
            return false;
        }
        var stack = exception.getStackTrace();
        for (var index = 0; index + 1 < stack.length; index++) {
            var frame = stack[index].getClassName();
            if (isParley(frame)) {
                // the first frame from the top that is Parley's: Parley threw it itself, after the JDK frames above
                return false;
            }
            if (isJdk(frame) && isParley(stack[index + 1].getClassName())) {
                var called = frame + "." + stack[index].getMethodName();
                for (var validator : JDK_VALIDATORS) {
                    if (called.startsWith(validator)) {
                        return false;
                    }
                }
                return true;
            }
        }
        return false;
    }

    private static boolean isParley(String className) {
        return className.startsWith("com.github.auties00.parley.")
                && !className.startsWith("com.github.auties00.parley.fuzz.")
                && !className.startsWith("com.github.auties00.parley.harness.");
    }

    private static boolean isJdk(String className) {
        return className.startsWith("java.") || className.startsWith("javax.") || className.startsWith("jdk.")
                || className.startsWith("sun.");
    }

    /// {@return whether `cause` is a failure no check of the input throws}
    private static boolean internalFailure(Throwable cause) {
        return jdkMisuse(cause)
                || cause instanceof Error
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

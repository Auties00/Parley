package com.github.auties00.parley.framing;

import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.StreamConnection;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Objects;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/// Writes the frames of a [StreamConnection] from a thread of its own, so that no sender blocks on the network.
///
/// A sender [acquires][#acquire(int)] a buffer, fills it with one whole frame and [submits][#submit(ByteBuffer)] it;
/// the call only queues the frame and returns at once. The writer thread writes queued frames in submission order, so
/// frames never interleave. Two limits keep a stalled stream (a peer that stops reading, a path that died while TCP
/// still retransmits) from holding anyone up:
///
/// - The queue holds at most a fixed number of bytes; a frame that does not fit makes room by dropping the oldest
///   queued frames, as a congested link drops datagrams, so the newest frames always go out. The newest are the ones
///   that matter: fresher media, and the last records of a session (a DTLS `close_notify`, an SCTP `ABORT`), which
///   [#shutdownOutput()] follows at once and which a full queue of the session's own traffic would otherwise lose.
///   Only a frame longer than the whole queue is refused, and its sender is told. A [control
///   frame][#submitControl(ByteBuffer)] is never dropped to make room: it is a request its sender sends once over the
///   reliable stream and waits for, so dropping it would cost the sender its whole timeout; the queue may exceed its
///   limit by the control frames it holds, which are few and small.
/// - A frame whose write has not finished within the stall timeout fails the writer: the connection is closed, which
///   ends the blocked write and the connection's reader, and every later submission fails. A watchdog thread from
///   the writer's factory enforces it, so a stall is noticed whether or not anything more is submitted.
///
/// A sender that counts what it sends passes an [Accounting] with the frame: each such frame is reported once, as
/// written when its last byte reached the connection, or as discarded when the writer dropped it to make room or
/// discarded it on [#close()] or a failure. A frame [#submit(ByteBuffer,Accounting,int)] refuses or fails is not
/// reported; its sender learns of it from the result or the exception.
///
/// Since only the writer thread, which nothing else interrupts, touches the connection's write side, interrupting a
/// sender never closes the connection.
///
/// Buffers are recycled once written, and the writer keeps the buffer of every media-sized frame, one of 2048 bytes or
/// less, however short, so once a flow has reached its deepest queue it allocates no more buffers, however the sender and the writer
/// thread interleave. The buffers kept are as many as the flow ever had in use at once, so a flow keeps the memory of
/// its deepest queue for as long as the writer lives.
///
/// On Windows the writer thread is a platform thread even when the factory makes virtual ones: there a virtual thread
/// parked in a blocking socket operation can miss its wakeup while another virtual thread is parked on the same
/// socket, and then waits for good with the data or the end of the stream unread (a pure-JDK reproducer, one reading
/// and one writing virtual thread on each end of a loopback connection, loses the end of the stream in about 1 run in
/// 100; with either thread a platform one, none in 2000). The connection's reader is the other thread, so a platform
/// writer leaves at most one virtual thread parked on the socket. The platform thread takes the name, daemon status
/// and uncaught exception handler of the thread the factory made, which the factory still creates first, so a factory
/// that counts its threads sees the writer; a factory (or the [ParleyThreadRole#WRITER] role of a runtime) that makes
/// platform threads has its own thread used as it is.
public final class FrameWriter implements AutoCloseable {
    /// Whether the writer thread is made a platform thread when the factory makes a virtual one: on Windows only,
    /// where two virtual threads parked on one socket can lose a wakeup.
    private static final boolean PLATFORM_WRITER = System.getProperty("os.name", "")
            .toLowerCase(java.util.Locale.ROOT).startsWith("windows");

    /// The bytes queued at most by default: a few hundred media packets, about a second of a high video rate.
    public static final int DEFAULT_MAX_QUEUED_BYTES = 512 * 1024;

    /// The smallest buffer handed out, large enough for any media packet, so buffers are interchangeable.
    private static final int MIN_BUFFER = 2048;

    /// The largest buffer recycled; bigger frames are rare and their buffers are left to the garbage collector.
    private static final int MAX_POOLED_BUFFER = 8192;

    /// The most buffers larger than [#MIN_BUFFER] kept for reuse.
    private static final int MAX_POOLED_LARGE = 64;

    /// The connection.
    private final StreamConnection connection;

    /// The clock of the stall timeout.
    private final MonotonicClock clock;

    /// The longest a single frame's write may take, in nanoseconds.
    private final long stallNanos;

    /// The bytes the queue holds at most.
    private final int maxQueuedBytes;

    /// Called once when the writer fails, after the connection is closed.
    private final Runnable onFailure;

    /// The lock guarding every field below.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when a frame is queued, the output is to end, or the writer closes.
    private final Condition ready = lock.newCondition();

    /// Signalled when a write starts while the stall watchdog waits for one, or when the writer closes, fails or
    /// returns.
    private final Condition watch = lock.newCondition();

    /// Whether the stall watchdog waits for a write to start, so the writer thread signals [#watch] only then.
    private boolean watchIdle;

    /// The frames waiting to be written, a ring of [#queueSize] entries from [#queueHead], the oldest first.
    private ByteBuffer[] queue = new ByteBuffer[16];

    /// The accounting of each queued frame, at the frame's index, `null` for none.
    private Accounting[] queueAccounting = new Accounting[16];

    /// The bytes each queued frame reports to its accounting, at the frame's index.
    private int[] queueAccounted = new int[16];

    /// Whether each queued frame is a control frame, which is never dropped to make room, at the frame's index.
    private boolean[] queueControl = new boolean[16];

    /// The index of the oldest queued frame.
    private int queueHead;

    /// The frames queued.
    private int queueSize;

    /// The recycled buffers of exactly [#MIN_BUFFER] bytes, the most recently written first.
    ///
    /// Every such buffer is kept: one is allocated only while this is empty, so it never holds more than the flow had
    /// in use at once, and a queue of media packets that drains, however short they are, is refilled from buffers it
    /// already used.
    private final ArrayDeque<ByteBuffer> smallPool = new ArrayDeque<>();

    /// The recycled buffers larger than [#MIN_BUFFER] and at most [#MAX_POOLED_BUFFER] bytes.
    private final ArrayDeque<ByteBuffer> largePool = new ArrayDeque<>();

    /// The bytes of the queued frames.
    private int queuedBytes;

    /// Whether a write is in progress.
    ///
    /// A flag of its own rather than a negative [#writeStartedNanos], since a [MonotonicClock] reading may be negative.
    private boolean writing;

    /// When the write in progress started, meaningful only while [#writing].
    private long writeStartedNanos;

    /// The frames dropped because the queue was full.
    private long dropped;

    /// Whether the writer was closed.
    private boolean closed;

    /// Whether the writer refuses new frames and ends the connection's output once the queued ones are written.
    private boolean ending;

    /// Whether the writer thread has returned.
    private boolean finished;

    /// The writer thread, which [#awaitTermination()] joins.
    private final Thread writingThread;

    /// Why the writer failed, or `null`.
    private IOException failure;

    /// Creates the writer and starts its thread.
    ///
    /// @param connection     the connection written to
    /// @param threadFactory  the factory of the writer thread and of the stall watchdog; one
    ///                       [ParleyRuntime#asSingleFactory(ParleyThreadRole)] returned starts the writer from the
    ///                       runtime's [ParleyThreadRole#WRITER] role and the watchdog from its
    ///                       [ParleyThreadRole#TIMER] role
    /// @param clock          the clock of the stall timeout
    /// @param maxQueuedBytes the bytes the queue holds at most, positive
    /// @param stallTimeout   the longest a single frame's write may take before the writer fails
    /// @param onFailure      called once, on the thread that detected the failure, after the connection is closed
    public FrameWriter(StreamConnection connection, ThreadFactory threadFactory, MonotonicClock clock,
                       int maxQueuedBytes, Duration stallTimeout, Runnable onFailure) {
        this.connection = Objects.requireNonNull(connection, "connection cannot be null");
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
        this.onFailure = Objects.requireNonNull(onFailure, "onFailure cannot be null");
        Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        if (maxQueuedBytes <= 0) {
            throw new IllegalArgumentException("maxQueuedBytes must be positive: " + maxQueuedBytes);
        }
        this.maxQueuedBytes = maxQueuedBytes;
        this.stallNanos = stallTimeout.toNanos();
        var body = LogContext.current().bind(this::run);
        var thread = ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.WRITER).newThread(body);
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused to create a thread");
        }
        var watchdog = ParleyRuntime.roleThreads(threadFactory, ParleyThreadRole.TIMER)
                .newThread(LogContext.current().bind(this::watchStall));
        if (watchdog == null) {
            throw new IllegalStateException("the thread factory refused to create a thread");
        }
        this.writingThread = writerThread(thread, body, PLATFORM_WRITER);
        writingThread.start();
        watchdog.start();
    }

    /// {@return `thread`, or, when `platform` is set and `thread` is virtual, an unstarted platform daemon thread
    /// that runs `body` under its name and uncaught exception handler}
    ///
    /// @param thread   the unstarted thread the factory made to run `body`
    /// @param body     the writer's body
    /// @param platform whether a virtual thread is replaced
    static Thread writerThread(Thread thread, Runnable body, boolean platform) {
        if (!platform || !thread.isVirtual()) {
            return thread;
        }
        return Thread.ofPlatform()
                .name(thread.getName())
                .daemon(true)
                .uncaughtExceptionHandler(thread.getUncaughtExceptionHandler())
                .unstarted(body);
    }

    /// {@return a buffer with position `0` and limit `size` to fill with one frame}
    ///
    /// The buffer belongs to the caller until it passes it to [#submit(ByteBuffer)].
    ///
    /// @param size the frame's length in bytes
    public ByteBuffer acquire(int size) {
        lock.lock();
        try {
            if (size <= MIN_BUFFER) {
                var buffer = smallPool.pollFirst();
                if (buffer != null) {
                    return buffer.clear().limit(size);
                }
            }
            for (var count = largePool.size(); count > 0; count--) {
                var buffer = largePool.poll();
                if (buffer.capacity() >= size) {
                    return buffer.clear().limit(size);
                }
                largePool.add(buffer);
            }
        } finally {
            lock.unlock();
        }
        return ByteBuffer.allocate(Math.max(size, MIN_BUFFER)).limit(size);
    }

    /// Queues a frame no one accounts for; see [#submit(ByteBuffer,Accounting,int)].
    ///
    /// @param frame a buffer from [#acquire(int)], filled and flipped
    /// @return `true` when the frame was queued, `false` when it is longer than the queue's limit and was dropped
    /// @throws IOException if the writer failed or was closed
    public boolean submit(ByteBuffer frame) throws IOException {
        return submit(frame, null, 0, false);
    }

    /// Queues a control frame: one that is never dropped to make room for a later frame, such as a request its sender
    /// sends once and then waits for an answer to. Room for it is made, as for any frame, by dropping the oldest
    /// frames that are not control frames; when they are not enough, the frame is queued past the limit.
    ///
    /// @param frame a buffer from [#acquire(int)], filled and flipped
    /// @return `true` when the frame was queued, `false` when it is longer than the queue's limit and was dropped
    /// @throws IOException if the writer failed or was closed
    public boolean submitControl(ByteBuffer frame) throws IOException {
        return submit(frame, null, 0, true);
    }

    /// Queues a frame: the bytes between the buffer's position and its limit.
    ///
    /// The buffer belongs to the writer from now on, whatever the outcome. When the queue cannot take the frame, the
    /// oldest queued frames are dropped until it can; each counts in [#dropped()] and is reported to its accounting
    /// as discarded.
    ///
    /// @param frame          a buffer from [#acquire(int)], filled and flipped
    /// @param accounting     told once whether the frame was written or discarded, or `null` for none; it is called
    ///                       on the writer thread or a sender's, under the writer's lock, so it only updates
    ///                       counters and never calls the writer
    /// @param accountedBytes the bytes reported with the frame: the datagram it carries, not its framing
    /// @return `true` when the frame was queued, `false` when it is longer than the queue's limit and was dropped
    ///         without being reported
    /// @throws IOException if the writer failed or was closed; the frame is not reported
    public boolean submit(ByteBuffer frame, Accounting accounting, int accountedBytes) throws IOException {
        return submit(frame, accounting, accountedBytes, false);
    }

    /// Queues a frame, a control frame when `control` is set; see [#submit(ByteBuffer,Accounting,int)] and
    /// [#submitControl(ByteBuffer)].
    private boolean submit(ByteBuffer frame, Accounting accounting, int accountedBytes, boolean control)
            throws IOException {
        IOException stalled = null;
        lock.lock();
        try {
            if (failure != null) {
                recycle(frame);
                throw new IOException("the stream writer failed", failure);
            }
            if (closed || ending) {
                recycle(frame);
                throw new IOException("the stream writer is closed");
            }
            if (writing && clock.nanos() - writeStartedNanos > stallNanos) {
                stalled = new IOException("a write made no progress for " + Duration.ofNanos(stallNanos));
                failure = stalled;
                recycle(frame);
            } else if (frame.remaining() > maxQueuedBytes) {
                dropped++;
                recycle(frame);
                return false;
            } else {
                // the frame being written and the queued control frames still count in queuedBytes, so the
                // droppable frames may run out before the new frame fits; it is queued anyway, past the limit by at
                // most those
                makeRoom((long) queuedBytes + frame.remaining() - maxQueuedBytes);
                queuedBytes += frame.remaining();
                enqueue(frame, accounting, accountedBytes, control);
                ready.signal();
                return true;
            }
        } finally {
            lock.unlock();
        }
        fail();
        throw stalled;
    }

    /// {@return the frames dropped so far because the queue was full: the oldest ones dropped to make room, and any
    /// frame longer than the queue}
    public long dropped() {
        lock.lock();
        try {
            return dropped;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the bytes queued and not yet written}
    public int queuedBytes() {
        lock.lock();
        try {
            return queuedBytes;
        } finally {
            lock.unlock();
        }
    }

    /// Stops the writer: queued frames are discarded and later submissions fail. The connection is left to its
    /// owner. Calling it again has no effect.
    ///
    /// @see #shutdownOutput()
    @Override
    public void close() {
        lock.lock();
        try {
            closed = true;
            discardQueue();
            queuedBytes = 0;
            ready.signalAll();
            watch.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Waits for the writer thread to end, which it does once the writer is closed or failed, or ended the
    /// connection's output. A closed writer's thread may still be in a write, which returns once the connection is
    /// closed; the owner closes the connection first. Returns at once when called on the writer thread.
    ///
    /// @throws InterruptedException if the calling thread is interrupted while it waits
    public void awaitTermination() throws InterruptedException {
        if (writingThread != Thread.currentThread()) {
            writingThread.join();
        }
    }

    /// Stops taking frames and, once the frames already queued are written, [ends the connection's
    /// output][StreamConnection#shutdownOutput()], so the peer reads them all and then the end of the stream. Returns
    /// at once; later submissions fail.
    ///
    /// A sender's last frames (a goodbye such as a DTLS `close_notify`) reach the peer this way although
    /// [#submit(ByteBuffer)] only queues them. The frames are still written under the stall timeout; a failure or a
    /// [#close()] before they are written discards the rest and leaves the output open. Calling it again, or after
    /// the writer closed or failed, has no effect.
    public void shutdownOutput() {
        lock.lock();
        try {
            if (ending || closed || failure != null || finished) {
                return;
            }
            ending = true;
            ready.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Fails the writer when a write made no progress within the stall timeout, until the writer thread returns or
    /// the writer closes or fails; runs on the watchdog thread the constructor starts.
    private void watchStall() {
        lock.lock();
        try {
            while (true) {
                if (finished || closed || failure != null) {
                    return;
                }
                if (!writing) {
                    watchIdle = true;
                    try {
                        watch.await();
                    } finally {
                        watchIdle = false;
                    }
                    continue;
                }
                var remaining = stallNanos - (clock.nanos() - writeStartedNanos);
                if (remaining < 0) {
                    failure = new IOException("a write made no progress for " + Duration.ofNanos(stallNanos));
                    break;
                }
                watch.awaitNanos(Math.max(remaining, 1));
            }
        } catch (InterruptedException exception) {
            return;
        } finally {
            lock.unlock();
        }
        fail();
    }

    /// Writes queued frames until the writer closes or fails.
    private void run() {
        try {
            write();
        } finally {
            lock.lock();
            try {
                finished = true;
                ready.signalAll();
                watch.signalAll();
            } finally {
                lock.unlock();
            }
        }
    }

    /// Writes queued frames until the writer closes or fails, or the output ends.
    private void write() {
        while (true) {
            ByteBuffer frame;
            Accounting accounting;
            int accounted;
            lock.lock();
            try {
                while (queueSize == 0 && !closed && failure == null && !ending) {
                    ready.await();
                }
                if (closed || failure != null) {
                    return;
                }
                if (queueSize == 0) {
                    endOutput();
                    return;
                }
                frame = queue[queueHead];
                accounting = queueAccounting[queueHead];
                accounted = queueAccounted[queueHead];
                removeHead();
                writeStartedNanos = clock.nanos();
                writing = true;
                if (watchIdle) {
                    watch.signal();
                }
            } catch (InterruptedException exception) {
                return;
            } finally {
                lock.unlock();
            }
            var size = frame.remaining();
            try {
                while (frame.hasRemaining()) {
                    connection.write(frame);
                }
            } catch (IOException | RuntimeException exception) {
                lock.lock();
                try {
                    if (accounting != null) {
                        accounting.discarded(accounted);
                    }
                    if (failure == null && !closed) {
                        failure = exception instanceof IOException io ? io : new IOException(exception);
                    } else {
                        return;
                    }
                } finally {
                    lock.unlock();
                }
                fail();
                return;
            }
            lock.lock();
            try {
                writing = false;
                queuedBytes = Math.max(0, queuedBytes - size);
                recycle(frame);
                if (accounting != null) {
                    accounting.written(accounted);
                }
            } finally {
                lock.unlock();
            }
        }
    }

    /// Closes the connection after a failure and reports it.
    private void fail() {
        lock.lock();
        try {
            discardQueue();
            queuedBytes = 0;
            ready.signalAll();
            watch.signalAll();
        } finally {
            lock.unlock();
        }
        try {
            connection.close();
        } catch (IOException _) {
            // The connection is being abandoned; nothing more to release.
        }
        onFailure.run();
    }

    /// Ends the connection's output after the last queued frame was written; the caller holds [#lock].
    private void endOutput() {
        try {
            connection.shutdownOutput();
        } catch (IOException _) {
            // A connection that already failed has no output left to end; its reader learns of the failure.
        }
    }

    /// Drops the oldest frames that are not control frames until `excess` bytes are freed or none is left, reporting
    /// each as discarded; the caller holds [#lock].
    ///
    /// The control frames among the scanned ones keep their order and move up to just before the first frame not
    /// scanned, so only the frames up to that point are touched.
    ///
    /// @param excess the bytes to free; nothing is dropped unless it is positive
    private void makeRoom(long excess) {
        if (excess <= 0 || queueSize == 0) {
            return;
        }
        var length = queue.length;
        var scanned = 0;
        var freed = 0L;
        while (freed < excess && scanned < queueSize) {
            var index = (queueHead + scanned) % length;
            if (!queueControl[index]) {
                freed += queue[index].remaining();
            }
            scanned++;
        }
        // walks the scanned frames from the newest, moving each control frame to the highest slot not yet kept
        var write = scanned - 1;
        for (var read = scanned - 1; read >= 0; read--) {
            var from = (queueHead + read) % length;
            if (queueControl[from]) {
                if (write != read) {
                    var to = (queueHead + write) % length;
                    queue[to] = queue[from];
                    queueAccounting[to] = queueAccounting[from];
                    queueAccounted[to] = queueAccounted[from];
                    queueControl[to] = true;
                }
                write--;
            } else {
                var frame = queue[from];
                var accounting = queueAccounting[from];
                queuedBytes -= frame.remaining();
                dropped++;
                recycle(frame);
                if (accounting != null) {
                    accounting.discarded(queueAccounted[from]);
                }
            }
        }
        var removed = write + 1;
        for (var i = 0; i < removed; i++) {
            var index = (queueHead + i) % length;
            queue[index] = null;
            queueAccounting[index] = null;
            queueControl[index] = false;
        }
        queueHead = (queueHead + removed) % length;
        queueSize -= removed;
    }

    /// Appends a frame to the queue, growing the ring when it is full; the caller holds [#lock].
    private void enqueue(ByteBuffer frame, Accounting accounting, int accountedBytes, boolean control) {
        if (queueSize == queue.length) {
            var capacity = queue.length * 2;
            var frames = new ByteBuffer[capacity];
            var accountings = new Accounting[capacity];
            var accounted = new int[capacity];
            var controls = new boolean[capacity];
            for (var i = 0; i < queueSize; i++) {
                var index = (queueHead + i) % queue.length;
                frames[i] = queue[index];
                accountings[i] = queueAccounting[index];
                accounted[i] = queueAccounted[index];
                controls[i] = queueControl[index];
            }
            queue = frames;
            queueAccounting = accountings;
            queueAccounted = accounted;
            queueControl = controls;
            queueHead = 0;
        }
        var tail = (queueHead + queueSize) % queue.length;
        queue[tail] = frame;
        queueAccounting[tail] = accounting;
        queueAccounted[tail] = accountedBytes;
        queueControl[tail] = control;
        queueSize++;
    }

    /// Removes the oldest queued frame, leaving its buffer to the caller; the caller holds [#lock].
    private void removeHead() {
        queue[queueHead] = null;
        queueAccounting[queueHead] = null;
        queueControl[queueHead] = false;
        queueHead = (queueHead + 1) % queue.length;
        queueSize--;
    }

    /// Drops the oldest queued frame, recycling its buffer and reporting it as discarded; the caller holds [#lock].
    private void discardHead() {
        var frame = queue[queueHead];
        var accounting = queueAccounting[queueHead];
        var accounted = queueAccounted[queueHead];
        removeHead();
        recycle(frame);
        if (accounting != null) {
            accounting.discarded(accounted);
        }
    }

    /// Drops every queued frame, reporting each as discarded; the caller holds [#lock].
    private void discardQueue() {
        while (queueSize > 0) {
            discardHead();
        }
    }

    /// Keeps a buffer for reuse when the pool has room; the caller holds [#lock].
    private void recycle(ByteBuffer buffer) {
        var capacity = buffer.capacity();
        if (capacity == MIN_BUFFER) {
            smallPool.addFirst(buffer);
        } else if (capacity > MIN_BUFFER && capacity <= MAX_POOLED_BUFFER && largePool.size() < MAX_POOLED_LARGE) {
            largePool.add(buffer);
        }
    }

    /// The counters of a sender that accounts for the frames it submits.
    public interface Accounting {
        /// Counts a frame whose last byte reached the connection.
        ///
        /// @param bytes the bytes submitted with the frame
        void written(int bytes);

        /// Counts a frame the writer dropped to make room, or discarded when it closed or failed.
        ///
        /// @param bytes the bytes submitted with the frame
        void discarded(int bytes);
    }
}

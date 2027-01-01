package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.net.DeterministicScheduler;

import java.util.SplittableRandom;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.zip.CRC32C;

/// One direction of a trace's network: it decides, for every datagram sent, whether it is lost, how long it travels
/// and whether a copy travels too ([Impairment]), and hands each copy that arrives to its receiver as the trace's
/// [Delivery] says.
///
/// Every decision is drawn from the link's own random source, seeded from the trace, and every send, loss,
/// duplicate and delivery is an event of the trace's log, named `<link> #<index>` with the datagram's length and
/// CRC-32C, so the log shows what each datagram became. Each copy is a copy of its own: a receiver may change it,
/// as an SRTP layer decrypting in place does.
public final class TraceLink implements AutoCloseable {
    private final String name;
    private final Impairment impairment;
    private final Delivery delivery;
    private final DeterministicScheduler scheduler;
    private final TraceLog log;
    private final TraceActivity activity;
    private final Runnable afterDelivery;
    private final SplittableRandom random;
    private final AtomicLong sent = new AtomicLong();
    private final AtomicLong lost = new AtomicLong();
    private final AtomicLong duplicated = new AtomicLong();
    private final AtomicLong delivered = new AtomicLong();
    private final LinkedBlockingQueue<Runnable> handoffs = new LinkedBlockingQueue<>();
    private final Thread deliverer;
    private volatile boolean closed;
    private volatile boolean blocked;

    /// Creates a link.
    ///
    /// @param name          the link's name in the log
    /// @param impairment    what the link does to its datagrams
    /// @param delivery      how it hands them to the receiver
    /// @param scheduler     the trace's clock, on which delayed and scheduled deliveries run
    /// @param seed          the seed of the link's decisions
    /// @param log           the trace's log
    /// @param activity      the trace's count of deliveries under way on other threads
    /// @param afterDelivery run after each delivery the scheduler runs, such as a wait for the receiving endpoint
    ///                      to read the datagram, or `null` for nothing
    TraceLink(String name, Impairment impairment, Delivery delivery, DeterministicScheduler scheduler, long seed,
              TraceLog log, TraceActivity activity, Runnable afterDelivery) {
        this.name = name;
        this.impairment = impairment;
        this.delivery = delivery;
        this.scheduler = scheduler;
        this.log = log;
        this.activity = activity;
        this.afterDelivery = afterDelivery;
        this.random = new SplittableRandom(seed);
        if (delivery == Delivery.THREADED) {
            // created on the trace's thread, so it inherits the trace's randomness
            deliverer = Thread.ofPlatform().daemon().name("trace-" + name).start(this::deliverLoop);
        } else {
            deliverer = null;
        }
    }

    /// Carries one datagram, as the link's impairment and delivery decide.
    ///
    /// @param datagram the datagram, which the link copies
    /// @param deliver  hands one copy to the receiver, on the thread the delivery mode names
    public void transmit(byte[] datagram, Consumer<byte[]> deliver) {
        var index = sent.getAndIncrement();
        var label = name + " #" + index + " len=" + datagram.length + " crc=" + crc(datagram);
        log.record("send", label);
        if (closed) {
            log.record("closed", label);
            return;
        }
        if (blocked) {
            lost.incrementAndGet();
            log.record("block", label);
            return;
        }
        long first;
        long second;
        synchronized (random) {
            if (chance(impairment.lossPermille())) {
                lost.incrementAndGet();
                log.record("lose", label);
                return;
            }
            first = travel();
            second = chance(impairment.duplicatePermille()) ? travel() : -1;
        }
        dispatch(label, first, datagram.clone(), deliver);
        if (second >= 0) {
            duplicated.incrementAndGet();
            log.record("copy", label + " +" + second / 1_000_000 + "ms");
            dispatch(label + " copy", second, datagram.clone(), deliver);
        }
    }

    /// {@return the travel time of one copy, in nanoseconds}; the caller holds the random source
    private long travel() {
        var millis = (long) impairment.delayMillis();
        if (impairment.jitterMillis() > 0) {
            millis += random.nextInt(impairment.jitterMillis() + 1);
        }
        if (chance(impairment.reorderPermille())) {
            millis += impairment.holdMillis();
        }
        return millis * 1_000_000;
    }

    private boolean chance(int permille) {
        return permille > 0 && random.nextInt(1000) < permille;
    }

    /// Hands one copy over as the delivery mode says.
    private void dispatch(String label, long delayNanos, byte[] copy, Consumer<byte[]> deliver) {
        Runnable delivery = () -> {
            if (closed) {
                log.record("closed", label);
                return;
            }
            delivered.incrementAndGet();
            log.record("deliver", label);
            deliver.accept(copy);
        };
        switch (this.delivery) {
            case INLINE -> {
                if (delayNanos == 0) {
                    delivery.run();
                } else {
                    scheduler.schedule(delayNanos, () -> {
                        delivery.run();
                        settle();
                    });
                }
            }
            case SCHEDULED -> scheduler.schedule(delayNanos, () -> {
                delivery.run();
                settle();
            });
            case THREADED -> scheduler.schedule(delayNanos, () -> {
                activity.begin();
                handoffs.add(delivery);
            });
        }
    }

    private void settle() {
        if (afterDelivery != null) {
            afterDelivery.run();
        }
    }

    private void deliverLoop() {
        try {
            while (!closed || !handoffs.isEmpty()) {
                var next = handoffs.poll(50, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (next == null) {
                    continue;
                }
                try {
                    next.run();
                } finally {
                    activity.end();
                }
            }
        } catch (InterruptedException _) {
            // the trace is over
        }
    }

    /// Blocks the link, losing every datagram sent while it is blocked, as an outage of the path does, or unblocks it.
    /// Datagrams already on their way still arrive.
    ///
    /// @param blocked whether the link is blocked
    public void setBlocked(boolean blocked) {
        this.blocked = blocked;
        log.record(blocked ? "outage" : "restore", name);
    }

    /// {@return whether the link is blocked}
    public boolean blocked() {
        return blocked;
    }

    /// {@return the datagrams sent so far}
    public long sent() {
        return sent.get();
    }

    /// {@return the datagrams lost so far}
    public long lost() {
        return lost.get();
    }

    /// {@return the copies made so far}
    public long duplicated() {
        return duplicated.get();
    }

    /// {@return the copies delivered so far}
    public long delivered() {
        return delivered.get();
    }

    /// {@return the link's name}
    public String name() {
        return name;
    }

    /// Stops delivering: what is still on its way is dropped, and the delivery thread ends.
    @Override
    public void close() {
        closed = true;
        if (deliverer != null) {
            deliverer.interrupt();
            var dropped = new java.util.ArrayList<Runnable>();
            handoffs.drainTo(dropped);
            dropped.forEach(_ -> activity.end());
        }
    }

    private static String crc(byte[] datagram) {
        var crc = new CRC32C();
        crc.update(datagram);
        return String.format("%08x", crc.getValue());
    }
}

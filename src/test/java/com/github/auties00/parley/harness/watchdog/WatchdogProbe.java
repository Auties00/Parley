package com.github.auties00.parley.harness.watchdog;

import com.github.auties00.parley.harness.watchdog.lock.LockOrder;
import com.github.auties00.parley.harness.watchdog.lock.LockOrderAgent;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Array;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/// The program [WatchdogHarnessTest] runs in a JVM of its own, so the deadlocks and inversions it makes on purpose
/// stay out of the JVM of the suite, whose checkers would rightly fail on them. It prints one `RESULT name=value`
/// line per finding.
///
/// - `deadlocks`: deadlocks of virtual threads on `ReentrantLock`s, of a virtual and a platform thread on monitors,
///   and of two platform threads on monitors, beside threads that wait without being deadlocked;
/// - `lockorder`: [Inverter] rewritten as the agent rewrites Parley's classes, then driven through inversions and
///   through orders that are no inversion;
/// - `timeout`: [HangFixture] run through the JUnit launcher with the suite's `junit-platform.properties`.
public final class WatchdogProbe {
    private WatchdogProbe() {
    }

    /// Runs the mode `arguments[0]`.
    public static void main(String[] arguments) throws Throwable {
        switch (arguments[0]) {
            case "deadlocks" -> deadlocks();
            case "lockorder" -> lockOrder();
            case "timeout" -> timeout();
            case "forkdeadline" -> forkDeadline();
            default -> throw new IllegalArgumentException(arguments[0]);
        }
        System.out.flush();
        Runtime.getRuntime().halt(0);
    }

    private static void result(String name, Object value) {
        System.out.println("RESULT " + name + "=" + value);
    }

    private static void deadlocks() throws Exception {
        var ready = new CountDownLatch(8);
        var first = new ReentrantLock();
        var second = new ReentrantLock();
        Thread.ofVirtual().name("virtual-lock-a").start(() -> crossLocks(first, second, ready));
        Thread.ofVirtual().name("virtual-lock-b").start(() -> crossLocks(second, first, ready));
        var monitorA = new Object();
        var monitorB = new Object();
        Thread.ofVirtual().name("virtual-monitor").start(() -> crossMonitors(monitorA, monitorB, ready));
        Thread.ofPlatform().daemon().name("platform-monitor").start(() -> crossMonitors(monitorB, monitorA, ready));
        var monitorC = new Object();
        var monitorD = new Object();
        Thread.ofPlatform().daemon().name("platform-c").start(() -> crossMonitors(monitorC, monitorD, ready));
        Thread.ofPlatform().daemon().name("platform-d").start(() -> crossMonitors(monitorD, monitorC, ready));
        // a second deadlock of platform threads, which the JVM reports together with the first
        var monitorE = new Object();
        var monitorF = new Object();
        Thread.ofPlatform().daemon().name("platform-e").start(() -> crossMonitors(monitorE, monitorF, ready));
        Thread.ofPlatform().daemon().name("platform-f").start(() -> crossMonitors(monitorF, monitorE, ready));
        ready.await();
        // threads that wait, and are no deadlock: a wait for a notification, a timed park, and a thread blocked on
        // a lock its sleeping owner will release
        var waitMonitor = new Object();
        Thread.ofVirtual().name("not-waiting-for-notify").start(() -> {
            synchronized (waitMonitor) {
                try {
                    waitMonitor.wait();
                } catch (InterruptedException _) {
                }
            }
        });
        Thread.ofVirtual().name("not-timed-park").start(() -> LockSupport.parkNanos(TimeUnit.MINUTES.toNanos(5)));
        var held = new ReentrantLock();
        var holding = new CountDownLatch(1);
        Thread.ofPlatform().daemon().name("not-sleeping-owner").start(() -> {
            held.lock();
            holding.countDown();
            LockSupport.parkNanos(TimeUnit.MINUTES.toNanos(5));
        });
        holding.await();
        Thread.ofVirtual().name("not-blocked-on-sleeper").start(held::lock);
        Thread.sleep(500);
        var watchdog = HangWatchdog.instance();
        result("cyclesFirstScan", watchdog.scanNow().size());
        Thread.sleep(200);
        result("cyclesSecondScan", watchdog.scanNow().size());
        // the ThreadMXBean poll runs every second
        Thread.sleep(2500);
        var found = watchdog.deadlocksSince(0);
        result("deadlocks", found.size());
        for (var deadlock : found) {
            var names = new ArrayList<String>();
            for (var name : List.of("virtual-lock-a", "virtual-lock-b", "virtual-monitor", "platform-monitor",
                    "platform-c", "platform-d", "platform-e", "platform-f", "not-")) {
                if (deadlock.description().contains("\"" + name)) {
                    names.add(name);
                }
            }
            result("deadlock", String.join("+", names) + " dump=" + (deadlock.dump() != null
                    && deadlock.dump().toFile().isFile()));
        }
        result("scanFailure", watchdog.scanFailure());
    }

    private static void crossLocks(ReentrantLock mine, ReentrantLock theirs, CountDownLatch ready) {
        mine.lock();
        ready.countDown();
        awaitQuietly(ready);
        theirs.lock();
    }

    private static void crossMonitors(Object mine, Object theirs, CountDownLatch ready) {
        synchronized (mine) {
            ready.countDown();
            awaitQuietly(ready);
            synchronized (theirs) {
                ready.countDown();
            }
        }
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// The lock orders the `lockorder` mode drives, written as plain Java and rewritten at run time.
    public static final class Inverter {
        private final Object a = new Object();
        private final Object b = new Object();
        private final Object c = new Object();
        private final ReentrantLock lockA = new ReentrantLock();
        private final ReentrantLock lockB = new ReentrantLock();
        private final GuardLock guardA = new GuardLock();
        private final GuardLock guardB = new GuardLock();
        private final ReentrantReadWriteLock.WriteLock writeA = new ReentrantReadWriteLock().writeLock();
        private final ReentrantReadWriteLock.WriteLock writeB = new ReentrantReadWriteLock().writeLock();
        private final OrderedLock orderedA = new OrderedReentrantLock();
        private final OrderedLock orderedB = new OrderedReentrantLock();

        /// A lock called through a subclass of `ReentrantLock`, so the call's owner is this class.
        public static final class GuardLock extends ReentrantLock {
            @Override
            public void lock() {
                super.lock();
            }
        }

        /// A lock called through an interface of its own that extends `Lock`.
        public interface OrderedLock extends Lock {
        }

        /// The implementation of [OrderedLock].
        public static final class OrderedReentrantLock extends ReentrantLock implements OrderedLock {
        }

        public void guardsAB() {
            guardA.lock();
            try {
                guardB.lock();
                guardB.unlock();
            } finally {
                guardA.unlock();
            }
        }

        public void guardsBA() {
            guardB.lock();
            try {
                guardA.lock();
                guardA.unlock();
            } finally {
                guardB.unlock();
            }
        }

        public void writesAB() {
            writeA.lock();
            try {
                writeB.lock();
                writeB.unlock();
            } finally {
                writeA.unlock();
            }
        }

        public void writesBA() {
            writeB.lock();
            try {
                writeA.lock();
                writeA.unlock();
            } finally {
                writeB.unlock();
            }
        }

        public void orderedAB() {
            orderedA.lock();
            try {
                orderedB.lock();
                orderedB.unlock();
            } finally {
                orderedA.unlock();
            }
        }

        public void orderedBA() {
            orderedB.lock();
            try {
                orderedA.lock();
                orderedA.unlock();
            } finally {
                orderedB.unlock();
            }
        }

        public void monitorsAB() {
            synchronized (a) {
                synchronized (b) {
                    Thread.onSpinWait();
                }
            }
        }

        public void monitorsBA() {
            synchronized (b) {
                synchronized (a) {
                    Thread.onSpinWait();
                }
            }
        }

        public void locksAB() {
            lockA.lock();
            try {
                lockB.lock();
                lockB.unlock();
            } finally {
                lockA.unlock();
            }
        }

        public void locksBA() {
            lockB.lock();
            try {
                lockA.lock();
                lockA.unlock();
            } finally {
                lockB.unlock();
            }
        }

        public void monitorThenLock() {
            synchronized (a) {
                lockB.lock();
                lockB.unlock();
            }
        }

        public void lockThenMonitor() {
            lockB.lock();
            try {
                synchronized (a) {
                    Thread.onSpinWait();
                }
            } finally {
                lockB.unlock();
            }
        }

        public void tryLocksBA() {
            lockB.lock();
            try {
                if (lockA.tryLock()) {
                    lockA.unlock();
                }
                try {
                    if (lockA.tryLock(1, TimeUnit.SECONDS)) {
                        lockA.unlock();
                    }
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            } finally {
                lockB.unlock();
            }
        }

        public void reentrantAThenB() {
            synchronized (a) {
                synchronized (a) {
                    Thread.onSpinWait();
                }
                synchronized (b) {
                    Thread.onSpinWait();
                }
            }
        }

        public void monitorsBC() {
            synchronized (b) {
                synchronized (c) {
                    Thread.onSpinWait();
                }
            }
        }

        public void monitorsCA() {
            synchronized (c) {
                synchronized (a) {
                    Thread.onSpinWait();
                }
            }
        }

        public synchronized void callInto(Inverter other) {
            other.leaf();
        }

        public synchronized void leaf() {
            Thread.onSpinWait();
        }

        public synchronized void throwing() {
            throw new IllegalStateException("thrown inside a synchronized method");
        }

        public static synchronized void staticTouch() {
            Thread.onSpinWait();
        }

        public static synchronized void staticThen(Inverter other) {
            synchronized (other.a) {
                Thread.onSpinWait();
            }
        }

        public void aThenStatic() {
            synchronized (a) {
                staticTouch();
            }
        }

        /// Waits on a latch, without a limit, while holding a monitor; the latch is open, so it returns at once.
        public void waitUnderLock() throws InterruptedException {
            synchronized (a) {
                new CountDownLatch(0).await();
            }
        }

        /// Waits on an open latch with no lock held.
        public void waitUnlocked() throws InterruptedException {
            new CountDownLatch(0).await();
        }

        /// Awaits a condition of the one lock held, which the wait releases; another thread signals it.
        public void conditionUnderItsLock() throws InterruptedException {
            awaitSignalled(false);
        }

        /// Awaits a condition of a lock while holding a monitor too, which the wait does not release.
        public void conditionUnderTwoLocks() throws InterruptedException {
            awaitSignalled(true);
        }

        private void awaitSignalled(boolean underMonitor) throws InterruptedException {
            var condition = lockA.newCondition();
            var signalled = new boolean[1];
            // the signaller waits for the waiter to park on the condition: signalled before that, the waiter would
            // never wait, and the scenario would count nothing
            var signaller = Thread.ofPlatform().start(() -> {
                while (true) {
                    lockA.lock();
                    try {
                        if (lockA.hasWaiters(condition)) {
                            signalled[0] = true;
                            condition.signalAll();
                            return;
                        }
                    } finally {
                        lockA.unlock();
                    }
                    java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
                }
            });
            if (underMonitor) {
                synchronized (b) {
                    awaitOn(condition, signalled);
                }
            } else {
                awaitOn(condition, signalled);
            }
            signaller.join(10_000);
        }

        private void awaitOn(java.util.concurrent.locks.Condition condition, boolean[] signalled) {
            lockA.lock();
            try {
                while (!signalled[0]) {
                    condition.awaitUninterruptibly();
                }
            } finally {
                lockA.unlock();
            }
        }

        /// Calls a listener of the application with an ICE event, which the README lets block, while holding a
        /// monitor.
        public void listenerUnderLock() {
            java.util.function.Consumer<Object> listener = event -> {
            };
            synchronized (a) {
                listener.accept(new com.github.auties00.parley.ice.IceEvent.GatheringStateChanged(
                        com.github.auties00.parley.ice.IceGatheringState.COMPLETE));
            }
        }

        /// Calls the same listener with no lock held, and a consumer of another value under a lock.
        public void listenerOutsideLock() {
            java.util.function.Consumer<Object> listener = event -> {
            };
            listener.accept(new com.github.auties00.parley.ice.IceEvent.GatheringStateChanged(
                    com.github.auties00.parley.ice.IceGatheringState.COMPLETE));
            synchronized (a) {
                listener.accept("a packet, not an event");
            }
        }

        public void nestedLoop(int iterations) {
            for (var index = 0; index < iterations; index++) {
                synchronized (a) {
                    lockB.lock();
                    lockB.unlock();
                }
            }
        }
    }

    /// Loads [Inverter] rewritten, in a loader of its own.
    private static final class RewritingLoader extends ClassLoader {
        RewritingLoader() {
            super(WatchdogProbe.class.getClassLoader());
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (!name.equals(Inverter.class.getName())) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                var loaded = findLoadedClass(name);
                if (loaded != null) {
                    return loaded;
                }
                try (InputStream input = getParent().getResourceAsStream(name.replace('.', '/') + ".class")) {
                    var bytes = LockOrderAgent.rewrite(input.readAllBytes(), getParent());
                    if (bytes == null) {
                        throw new ClassNotFoundException(name + " was not rewritten");
                    }
                    return defineClass(name, bytes, 0, bytes.length);
                } catch (IOException exception) {
                    throw new ClassNotFoundException(name, exception);
                }
            }
        }
    }

    private static void lockOrder() throws Exception {
        var type = new RewritingLoader().loadClass(Inverter.class.getName());
        var constructor = type.getConstructor();
        scenario("monitors", type, constructor.newInstance(), "monitorsAB", "monitorsBA");
        scenario("locks", type, constructor.newInstance(), "locksAB", "locksBA");
        scenario("mixed", type, constructor.newInstance(), "monitorThenLock", "lockThenMonitor");
        scenario("tryLock", type, constructor.newInstance(), "locksAB", "tryLocksBA");
        scenario("subclass", type, constructor.newInstance(), "guardsAB", "guardsBA");
        scenario("writeLocks", type, constructor.newInstance(), "writesAB", "writesBA");
        scenario("lockInterface", type, constructor.newInstance(), "orderedAB", "orderedBA");
        scenario("subclassThenPlain", type, constructor.newInstance(), "guardsAB", "locksAB");
        scenario("consistent", type, constructor.newInstance(), "monitorsAB", "monitorsAB", "locksAB");
        scenario("reentrant", type, constructor.newInstance(), "reentrantAThenB", "monitorsAB");
        scenario("threeLocks", type, constructor.newInstance(), "monitorsAB", "monitorsBC", "monitorsCA");
        scenario("waitUnderLock", type, constructor.newInstance(), "waitUnderLock", "waitUnderLock");
        scenario("waitUnlocked", type, constructor.newInstance(), "waitUnlocked");
        scenario("conditionUnderItsLock", type, constructor.newInstance(), "conditionUnderItsLock");
        scenario("conditionUnderTwoLocks", type, constructor.newInstance(), "conditionUnderTwoLocks");
        scenario("listenerUnderLock", type, constructor.newInstance(), "listenerUnderLock");
        scenario("listenerOutsideLock", type, constructor.newInstance(), "listenerOutsideLock");
        // synchronized methods: x holds itself while calling into y, then y into x
        var x = constructor.newInstance();
        var y = constructor.newInstance();
        var before = LockOrder.sequence();
        type.getMethod("callInto", type).invoke(x, y);
        type.getMethod("callInto", type).invoke(y, x);
        result("synchronizedMethods", LockOrder.sequence() - before);
        // a synchronized method that throws must not leave its monitor counted as held
        try {
            type.getMethod("throwing").invoke(constructor.newInstance());
        } catch (java.lang.reflect.InvocationTargetException _) {
        }
        result("heldAfterThrow", LockOrder.held());
        // a static synchronized method locks its class: this.a, then the class, then the class, then this.a
        before = LockOrder.sequence();
        var p = constructor.newInstance();
        type.getMethod("aThenStatic").invoke(p);
        type.getMethod("staticThen", type).invoke(null, p);
        result("staticSynchronized", LockOrder.sequence() - before);
        result("heldAfterAll", LockOrder.held());
        result("descriptionNamesSite", LockOrder.violationsSince(0).getFirst().description()
                .contains("WatchdogProbe.java:"));
        // the steady state allocates nothing
        var loop = type.getMethod("nestedLoop", int.class);
        var inverter = constructor.newInstance();
        loop.invoke(inverter, 200_000);
        var bean = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var allocated = bean.getCurrentThreadAllocatedBytes();
        loop.invoke(inverter, 100_000);
        result("allocatedBytesFor100000", bean.getCurrentThreadAllocatedBytes() - allocated);
        result("acquisitions", LockOrder.acquisitions());
    }

    private static void scenario(String name, Class<?> type, Object instance, String... methods) throws Exception {
        var before = LockOrder.sequence();
        for (var method : methods) {
            type.getMethod(method).invoke(instance);
        }
        result(name, LockOrder.sequence() - before);
    }

    /// The tests the `timeout` mode runs: the first deadlocks its own thread on a monitor, past a budget of two
    /// seconds; the second shows that the run goes on.
    @TestMethodOrder(MethodOrderer.OrderAnnotation.class)
    public static final class HangFixture {
        private static final Object FIRST = new Object();
        private static final Object SECOND = new Object();

        @Test
        @Order(1)
        @Timeout(2)
        void hangs() throws InterruptedException {
            var holding = new CountDownLatch(1);
            synchronized (FIRST) {
                Thread.ofPlatform().daemon().name("fixture-other").start(() -> {
                    synchronized (SECOND) {
                        holding.countDown();
                        synchronized (FIRST) {
                            Thread.onSpinWait();
                        }
                    }
                });
                holding.await();
                synchronized (SECOND) {
                    Thread.onSpinWait();
                }
            }
        }

        @Test
        @Order(2)
        void runsAfterTheHang() {
            Thread.onSpinWait();
        }
    }

    private static void timeout() throws Exception {
        var started = System.nanoTime();
        var launcher = Class.forName("org.junit.platform.launcher.core.LauncherFactory").getMethod("create")
                .invoke(null);
        var builderType = Class.forName("org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder");
        var builder = builderType.getMethod("request").invoke(null);
        var selectorType = Class.forName("org.junit.platform.engine.DiscoverySelector");
        var selectors = Array.newInstance(selectorType, 1);
        Array.set(selectors, 0, Class.forName("org.junit.platform.engine.discovery.DiscoverySelectors")
                .getMethod("selectClass", Class.class).invoke(null, HangFixture.class));
        builderType.getMethod("selectors", selectors.getClass()).invoke(builder, selectors);
        var request = builderType.getMethod("build").invoke(builder);
        var listenerType = Class.forName("org.junit.platform.launcher.TestExecutionListener");
        var listener = Proxy.newProxyInstance(listenerType.getClassLoader(), new Class<?>[]{listenerType},
                (_, method, arguments) -> {
                    if (method.getName().equals("executionFinished")) {
                        var identifier = arguments[0];
                        var isTest = (boolean) identifier.getClass().getMethod("isTest").invoke(identifier);
                        if (isTest) {
                            var name = identifier.getClass().getMethod("getDisplayName").invoke(identifier);
                            var outcome = arguments[1];
                            var status = outcome.getClass().getMethod("getStatus").invoke(outcome);
                            var thrown = (java.util.Optional<?>) outcome.getClass().getMethod("getThrowable")
                                    .invoke(outcome);
                            result("test", name + " " + status);
                            if (thrown.isPresent()) {
                                var throwable = (Throwable) thrown.get();
                                result("thrown", name + " " + throwable.getClass().getName());
                                for (var suppressed : throwable.getSuppressed()) {
                                    var text = String.valueOf(suppressed.getMessage());
                                    result("suppressed", name + " " + suppressed.getClass().getSimpleName()
                                            + " dumpExists=" + dumpExists(text)
                                            + " deadlock=" + text.contains("found a deadlock"));
                                }
                            }
                        }
                    }
                    return null;
                });
        var listeners = Array.newInstance(listenerType, 1);
        Array.set(listeners, 0, listener);
        var launcherType = Class.forName("org.junit.platform.launcher.Launcher");
        launcherType.getMethod("execute", Class.forName("org.junit.platform.launcher.LauncherDiscoveryRequest"),
                listeners.getClass()).invoke(launcher, request, listeners);
        result("seconds", (System.nanoTime() - started) / 1_000_000_000);
    }

    /// Hangs past a fork deadline the arguments of the probe JVM set, outside any test, as a class initializer or the
    /// JVM's exit would: the watchdog must dump the threads and then halt the JVM.
    private static void forkDeadline() throws InterruptedException {
        HangWatchdog.instance();
        result("started", true);
        System.out.flush();
        var lock = new Object();
        synchronized (lock) {
            while (true) {
                lock.wait();
            }
        }
    }

    private static boolean dumpExists(String text) {
        var marker = "thread dump when the timeout fired: ";
        var start = text.indexOf(marker);
        if (start < 0) {
            return false;
        }
        var end = text.indexOf('\n', start);
        var path = text.substring(start + marker.length(), end < 0 ? text.length() : end).trim();
        return new java.io.File(path).isFile();
    }
}

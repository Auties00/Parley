package com.github.auties00.parley.net;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;

/// Probes whether this JVM lets a TCP connection share the port of a listener, which the system stack's passive
/// ICE-TCP server-reflexive gathering needs: Linux and macOS do with `SO_REUSEPORT`, Windows only when the JDK binds
/// non-exclusively (`-Dsun.net.useExclusiveBind=false`).
public final class PortSharing {
    private PortSharing() {
    }

    /// {@return whether a connection can be bound to the address and port of a shared listener}
    public static boolean supported() {
        var stack = NetworkStack.system(Thread.ofVirtual().name("port-sharing-", 0).factory());
        var loopback = InetAddress.ofLiteral("127.0.0.1");
        try (var target = stack.listenTcp(new InetSocketAddress(loopback, 0));
             var listener = stack.listenTcp(new InetSocketAddress(loopback, 0), true);
             var connection = stack.connectTcp(target.localAddress(), Duration.ofSeconds(5), listener.localAddress())) {
            return connection.isOpen();
        } catch (IOException exception) {
            return false;
        }
    }
}

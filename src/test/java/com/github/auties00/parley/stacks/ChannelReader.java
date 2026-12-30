package com.github.auties00.parley.stacks;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelMessage;

import java.io.IOException;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

/// Reads one of Parley's data channels on a virtual thread of its own until it closes, keeping every message as a
/// [Payload].
final class ChannelReader {
    private final DataChannel channel;
    private final List<Payload> messages = new CopyOnWriteArrayList<>();
    private final Object monitor = new Object();
    private volatile String ending;

    private ChannelReader(DataChannel channel) {
        this.channel = channel;
    }

    /// {@return a reader of `channel`, started}
    static ChannelReader start(DataChannel channel) {
        var reader = new ChannelReader(channel);
        Thread.ofVirtual().name("stacks-read-" + channel.label()).start(reader::read);
        return reader;
    }

    private void read() {
        try {
            while (true) {
                var message = channel.receive();
                messages.add(switch (message) {
                    case DataChannelMessage.Text(var value) -> Payload.text(value);
                    case DataChannelMessage.Binary(var value) -> {
                        var bytes = new byte[value.remaining()];
                        value.get(bytes);
                        yield Payload.binary(bytes);
                    }
                });
                signal();
            }
        } catch (ClosedChannelException closed) {
            ending = "closed";
        } catch (IOException | RuntimeException failure) {
            ending = failure.toString();
        } catch (InterruptedException interrupted) {
            ending = "interrupted";
        }
        signal();
    }

    private void signal() {
        synchronized (monitor) {
            monitor.notifyAll();
        }
    }

    /// {@return the messages once there are at least `count`, waiting up to `timeout`; the list may hold more}
    List<Payload> await(int count, Duration timeout) throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        synchronized (monitor) {
            while (messages.size() < count) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    throw new AssertionError("Parley received " + messages.size() + " of " + count + " messages on "
                            + channel.label() + " within " + timeout + "; reading ended: " + ending);
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
            return List.copyOf(messages);
        }
    }

    /// {@return the messages so far}
    List<Payload> messages() {
        return List.copyOf(messages);
    }

    /// {@return how the reading ended, waiting up to `timeout` for it to end; empty if it still reads}
    Optional<String> awaitEnding(Duration timeout) throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        synchronized (monitor) {
            while (ending == null) {
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    break;
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
        }
        return Optional.ofNullable(ending);
    }

    /// {@return how the reading ended, or empty while it reads}
    Optional<String> ending() {
        return Optional.ofNullable(ending);
    }
}

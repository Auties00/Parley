package com.github.auties00.parley.it;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/// A minimal HTTP/1.1 server on 127.0.0.1 that serves one page and relays values between a test and that page.
///
/// `GET /` returns the page (whatever its query). `GET /<name>` blocks until a value is stored under `<name>`
/// (published by the test or posted by the page) and returns it, answering `504` after a minute so the page asks
/// again. `POST /<name>` stores the body under `<name>`, replacing the previous one, and `POST /log` appends a line
/// to [#logs()]. Names may contain slashes (`cmd/3`). Bodies are kept as bytes, so binary fixtures survive. Each
/// connection carries one request and is closed after the response.
final class SignalingServer implements AutoCloseable {
    /// How long a `GET` of a value nobody stored yet blocks before the page is told to ask again.
    private static final Duration GET_WAIT = Duration.ofSeconds(60);

    private final ServerSocket socket;
    private final byte[] page;
    private final Map<String, byte[]> values = new ConcurrentHashMap<>();
    private final List<String> logs = new CopyOnWriteArrayList<>();
    private final Object monitor = new Object();
    private final Thread acceptor;

    private SignalingServer(ServerSocket socket, byte[] page) {
        this.socket = socket;
        this.page = page;
        this.acceptor = Thread.ofVirtual().name("it-http-accept").start(this::acceptLoop);
    }

    /// {@return a server serving `page` on an ephemeral loopback port}
    static SignalingServer start(String page) throws IOException {
        var socket = new ServerSocket();
        socket.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        return new SignalingServer(socket, page.getBytes(StandardCharsets.UTF_8));
    }

    /// {@return the URL of the page, without a query}
    String url() {
        return "http://127.0.0.1:" + socket.getLocalPort() + "/";
    }

    /// Publishes `value` under `name`, waking a page blocked on `GET /<name>`.
    void publish(String name, String value) {
        publish(name, value.getBytes(StandardCharsets.UTF_8));
    }

    /// Publishes `value` under `name`, waking a page blocked on `GET /<name>` and a test blocked in [#await].
    void publish(String name, byte[] value) {
        synchronized (monitor) {
            values.put(name, value);
            monitor.notifyAll();
        }
    }

    /// Waits up to `timeout` for a value posted or published under `name`, as UTF-8 text.
    Optional<String> await(String name, Duration timeout) throws InterruptedException {
        return awaitBytes(name, timeout).map(bytes -> new String(bytes, StandardCharsets.UTF_8));
    }

    /// Waits up to `timeout` for a value posted or published under `name`.
    Optional<byte[]> awaitBytes(String name, Duration timeout) throws InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        synchronized (monitor) {
            while (true) {
                var value = values.get(name);
                if (value != null) {
                    return Optional.of(value);
                }
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    return Optional.empty();
                }
                monitor.wait(Math.max(1, left / 1_000_000));
            }
        }
    }

    /// {@return the latest value posted under `name`, if any, as UTF-8 text}
    Optional<String> latest(String name) {
        return Optional.ofNullable(values.get(name)).map(bytes -> new String(bytes, StandardCharsets.UTF_8));
    }

    /// {@return the lines the page logged}
    List<String> logs() {
        return List.copyOf(logs);
    }

    private void acceptLoop() {
        while (!socket.isClosed()) {
            try {
                var client = socket.accept();
                Thread.ofVirtual().name("it-http").start(() -> serve(client));
            } catch (IOException exception) {
                return;
            }
        }
    }

    private void serve(Socket client) {
        try (client) {
            var input = client.getInputStream();
            var requestLine = readLine(input);
            if (requestLine.isEmpty()) {
                return;
            }
            var parts = requestLine.get().split(" ");
            var method = parts[0];
            var path = parts.length > 1 ? parts[1] : "/";
            var length = 0;
            Optional<String> header;
            while ((header = readLine(input)).isPresent() && !header.get().isEmpty()) {
                var line = header.get();
                var colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).trim().toLowerCase(Locale.ROOT).equals("content-length")) {
                    length = Integer.parseInt(line.substring(colon + 1).trim());
                }
            }
            var body = input.readNBytes(length);
            var output = client.getOutputStream();
            var query = path.indexOf('?');
            var name = path.substring(1, query < 0 ? path.length() : query);
            switch (method) {
                case "GET" -> {
                    if (name.isEmpty()) {
                        respond(output, 200, "text/html; charset=utf-8", page);
                    } else if (name.equals("favicon.ico")) {
                        respond(output, 404, "text/plain", new byte[0]);
                    } else {
                        var value = awaitBytes(name, GET_WAIT);
                        respond(output, value.isPresent() ? 200 : 504, "application/octet-stream",
                                value.orElse(new byte[0]));
                    }
                }
                case "POST" -> {
                    if (name.equals("log")) {
                        logs.add(new String(body, StandardCharsets.UTF_8));
                    } else {
                        publish(name, body);
                    }
                    respond(output, 204, "text/plain", new byte[0]);
                }
                default -> respond(output, 405, "text/plain", new byte[0]);
            }
        } catch (IOException | InterruptedException exception) {
            // The page reloads or the test ends; the page asks again for anything it still needs
        }
    }

    private static Optional<String> readLine(InputStream input) throws IOException {
        var buffer = new ByteArrayOutputStream();
        int read;
        while ((read = input.read()) != -1) {
            if (read == '\n') {
                var line = buffer.toString(StandardCharsets.ISO_8859_1);
                return Optional.of(line.endsWith("\r") ? line.substring(0, line.length() - 1) : line);
            }
            buffer.write(read);
        }
        return buffer.size() == 0 ? Optional.empty() : Optional.of(buffer.toString(StandardCharsets.ISO_8859_1));
    }

    private static void respond(OutputStream output, int status, String type, byte[] body) throws IOException {
        var head = "HTTP/1.1 " + status + " X\r\nContent-Type: " + type + "\r\nContent-Length: " + body.length
                + "\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n";
        output.write(head.getBytes(StandardCharsets.ISO_8859_1));
        output.write(body);
        output.flush();
    }

    @Override
    public void close() throws IOException {
        socket.close();
        acceptor.interrupt();
    }
}

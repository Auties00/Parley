package com.github.auties00.parley.it;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;

/// A W3C WebDriver client over plain HTTP/1.1, enough to open a page in a browser a driver such as `safaridriver`
/// controls: one request per connection, JSON bodies written and returned as text.
///
/// @spec https://www.w3.org/TR/webdriver2/ WebDriver
/// @spec https://www.rfc-editor.org/rfc/rfc9112.html RFC 9112: HTTP/1.1
final class WebDriverClient {
    /// How long one request may take; creating a session starts the browser.
    private static final int READ_TIMEOUT_MILLIS = 60_000;

    private final InetSocketAddress endpoint;

    WebDriverClient(InetSocketAddress endpoint) {
        this.endpoint = endpoint;
    }

    /// Waits until the driver answers `GET /status`.
    void awaitReady(Duration timeout) throws IOException, InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            try {
                request("GET", "/status", "");
                return;
            } catch (IOException exception) {
                if (System.nanoTime() > deadline) {
                    throw new IOException("the WebDriver endpoint " + endpoint + " never answered", exception);
                }
                Thread.sleep(200);
            }
        }
    }

    /// Sends one command and returns the response body.
    ///
    /// @param method the HTTP method
    /// @param path   the command path, such as `/session`
    /// @param json   the JSON body, empty for none
    /// @return the response body
    /// @throws IOException if the driver cannot be reached or answers with an error status
    String request(String method, String path, String json) throws IOException {
        try (var socket = new Socket()) {
            socket.connect(endpoint, READ_TIMEOUT_MILLIS);
            socket.setSoTimeout(READ_TIMEOUT_MILLIS);
            var body = json.getBytes(StandardCharsets.UTF_8);
            var head = method + " " + path + " HTTP/1.1\r\nHost: " + endpoint.getHostString() + ":"
                    + endpoint.getPort() + "\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: "
                    + body.length + "\r\nConnection: close\r\n\r\n";
            var output = socket.getOutputStream();
            output.write(head.getBytes(StandardCharsets.ISO_8859_1));
            output.write(body);
            output.flush();
            var input = socket.getInputStream();
            var status = readLine(input);
            var parts = status.split(" ");
            if (parts.length < 2) {
                throw new IOException("malformed status line: " + status);
            }
            var code = Integer.parseInt(parts[1]);
            var length = -1;
            var chunked = false;
            String header;
            while (!(header = readLine(input)).isEmpty()) {
                var colon = header.indexOf(':');
                if (colon <= 0) {
                    continue;
                }
                var name = header.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                var value = header.substring(colon + 1).trim();
                if (name.equals("content-length")) {
                    length = Integer.parseInt(value);
                } else if (name.equals("transfer-encoding") && value.toLowerCase(Locale.ROOT).contains("chunked")) {
                    chunked = true;
                }
            }
            var response = chunked ? readChunked(input) : length >= 0 ? input.readNBytes(length)
                    : input.readAllBytes();
            var text = new String(response, StandardCharsets.UTF_8);
            if (code >= 400) {
                throw new IOException(method + " " + path + " answered " + code + ": " + text);
            }
            return text;
        }
    }

    private static byte[] readChunked(InputStream input) throws IOException {
        var result = new ByteArrayOutputStream();
        while (true) {
            var line = readLine(input);
            var semicolon = line.indexOf(';');
            var size = Integer.parseInt((semicolon < 0 ? line : line.substring(0, semicolon)).trim(), 16);
            if (size == 0) {
                while (!readLine(input).isEmpty()) {
                    // trailer fields are ignored
                }
                return result.toByteArray();
            }
            result.write(input.readNBytes(size));
            readLine(input);
        }
    }

    private static String readLine(InputStream input) throws IOException {
        var buffer = new ByteArrayOutputStream();
        int read;
        while ((read = input.read()) != -1) {
            if (read == '\n') {
                var line = buffer.toString(StandardCharsets.ISO_8859_1);
                return line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            }
            buffer.write(read);
        }
        if (buffer.size() == 0) {
            throw new IOException("connection closed before a complete line");
        }
        return buffer.toString(StandardCharsets.ISO_8859_1);
    }
}

package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.bytes.UsvString;
import java.nio.ByteBuffer;
import java.util.Objects;

/// A message received on, or sent over, a [DataChannel]: text or binary, as the payload protocol identifier of the
/// SCTP message says.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8831.html#section-6.6 RFC 8831: WebRTC Data Channels, Transferring User Data on a Data Channel
public sealed interface DataChannelMessage {
    /// {@return the size of the message payload in bytes: the UTF-8 length of a text message}
    int sizeBytes();

    /// A text message. It is sent UTF-8 encoded after the WebIDL `USVString` conversion, as the W3C `send` sends it:
    /// an unpaired surrogate goes on the wire as U+FFFD, so a received text is always well-formed.
    ///
    /// @param value the text, possibly empty
    /// @spec https://webidl.spec.whatwg.org/#idl-USVString Web IDL, USVString
    record Text(String value) implements DataChannelMessage {
        /// Validates the message.
        public Text {
            Objects.requireNonNull(value, "value");
        }

        /// {@inheritDoc} An unpaired surrogate counts three bytes, as it is sent as U+FFFD.
        ///
        /// @implNote This implementation counts the UTF-8 length without encoding the text, so it allocates nothing.
        ///
        /// @throws ArithmeticException if the UTF-8 length is above `Integer.MAX_VALUE`
        @Override
        public int sizeBytes() {
            return UsvString.utf8Length(value);
        }
    }

    /// A binary message. The bytes are copied in and the accessor returns a read-only view, so the message is
    /// immutable.
    ///
    /// @param value the bytes between position and limit, possibly none
    record Binary(ByteBuffer value) implements DataChannelMessage {
        /// The buffer an [#adopt(ByteBuffer)] call is constructing a message around, which the constructor keeps as it
        /// is, or `null`.
        ///
        /// It is a slice `adopt` has just made, which no other code can reach, so the constructor keeps a buffer only
        /// when it is that very slice and never a caller's. Calls on other threads may overwrite the field meanwhile;
        /// the constructor then copies the slice, which costs a copy and never immutability, so the field needs no
        /// synchronization: a racy read compares references and never follows one. A field rather than a scoped
        /// value, whose binding costs an allocation and a capturing lambda on every received message.
        private static ByteBuffer adopting;

        /// Copies the remaining bytes of `value`.
        public Binary {
            Objects.requireNonNull(value, "value");
            if (value != adopting) {
                var copy = ByteBuffer.allocate(value.remaining());
                copy.put(value.duplicate()).flip();
                // Kept writable, so the association can send the array as it is; only read-only views leave the
                // record
                value = copy;
            }
        }

        /// {@return a message over the remaining bytes of `owned` itself, not a copy}
        ///
        /// For a buffer whose bytes nobody writes again, as the payload the association hands over with each received
        /// message.
        ///
        /// @param owned the bytes between position and limit, given up by the caller
        static Binary adopt(ByteBuffer owned) {
            var view = owned.slice();
            adopting = view;
            var message = new Binary(view);
            if (adopting == view) {
                // The received payload is not kept reachable from the field
                adopting = null;
            }
            return message;
        }

        /// {@return a read-only view of the bytes, positioned at the first one}
        @Override
        public ByteBuffer value() {
            return value.asReadOnlyBuffer();
        }

        /// {@return the bytes for the association, which never writes to them: the message's own buffer, which the
        /// association sends without copying when it is writable, as a copied message's is, and copies when it is
        /// read-only, as an adopted received payload is}
        ByteBuffer wire() {
            return value.duplicate();
        }

        /// {@return a copy of the bytes}
        public byte[] toByteArray() {
            var bytes = new byte[value.remaining()];
            value.duplicate().get(bytes);
            return bytes;
        }

        @Override
        public int sizeBytes() {
            return value.remaining();
        }
    }
}

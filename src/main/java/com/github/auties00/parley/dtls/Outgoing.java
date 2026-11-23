package com.github.auties00.parley.dtls;

/// One element of a flight the connection sends and retransmits.
sealed interface Outgoing {
    /// {@return the epoch the element is sent in}
    long epoch();

    /// A handshake message, fragmented to fit the path.
    ///
    /// @param message the message
    /// @param epoch   the epoch
    record Message(HandshakeMessage message, long epoch) implements Outgoing {
    }

    /// A DTLS 1.2 `HelloVerifyRequest`, sent in an epoch 0 record with the DTLS 1.0 record version and, as RFC 6347
    /// section 4.2.1 requires, the record sequence number of the `ClientHello` it answers.
    ///
    /// @param payload  the encoded handshake message
    /// @param sequence the record sequence number of the `ClientHello` it answers
    /// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
    record HelloVerifyRequest(byte[] payload, long sequence) implements Outgoing {
        /// The DTLS 1.0 record version a `HelloVerifyRequest` is sent with.
        static final int RECORD_VERSION = 0xFEFF;

        @Override
        public long epoch() {
            return 0;
        }
    }

    /// A record sent as it is, such as a `ChangeCipherSpec`.
    ///
    /// @param contentType   the content type
    /// @param epoch         the epoch
    /// @param payload       the record payload
    /// @param recordVersion the record header version
    record Record(int contentType, long epoch, byte[] payload, int recordVersion) implements Outgoing {
        /// Creates a record with the DTLS 1.2 record version.
        ///
        /// @param contentType the content type
        /// @param epoch       the epoch
        /// @param payload     the record payload
        Record(int contentType, long epoch, byte[] payload) {
            this(contentType, epoch, payload, DtlsVersion.DTLS_1_2.wireValue());
        }
    }
}

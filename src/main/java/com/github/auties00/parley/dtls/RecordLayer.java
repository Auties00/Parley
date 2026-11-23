package com.github.auties00.parley.dtls;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.locks.ReentrantLock;
import java.util.HashMap;
import java.util.Map;

/// Encodes and decodes the DTLS records of one association, both record formats, with the keys of every epoch.
///
/// Epoch 0 records are `DTLSPlaintext` in either version. DTLS 1.2 protects epoch 1 records under the same 13-byte
/// header. DTLS 1.3 protects epochs 2 and above as `DTLSCiphertext` with the unified header, always written here with
/// a 16-bit sequence number and a length, and with the sequence number encrypted:
///
/// ```text
/// DTLSPlaintext : type(1) || version(2) || epoch(2) || sequence(6) || length(2) || fragment
/// DTLSCiphertext: 0b001 C S L EE (1) || sequence(1 or 2) || [length(2)] || encrypted(DTLSInnerPlaintext)
/// ```
///
/// Decoding authenticates each record, rejects replays with a [ReplayWindow] per protected epoch, and silently drops
/// anything malformed, from an unknown epoch or failing authentication, counting it; one bad record never ends the
/// association. Epoch 0 has no replay window: nothing authenticates its records, so none of them may change what later
/// records are accepted.
///
/// The read side is not thread-safe: the connection decodes under its lock. The write side (the write epochs, their
/// sequence numbers and the sealing) is guarded by a lock of its own, so application data is sealed while another
/// thread decodes under the connection's lock; that lock is only ever taken inside the connection's, never around
/// it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
final class RecordLayer {
    /// The `change_cipher_spec` content type, DTLS 1.2 only.
    static final int CHANGE_CIPHER_SPEC = 20;

    /// The `alert` content type.
    static final int ALERT = 21;

    /// The `handshake` content type.
    static final int HANDSHAKE = 22;

    /// The `application_data` content type.
    static final int APPLICATION_DATA = 23;

    /// The `ack` content type, DTLS 1.3 only.
    static final int ACK = 26;

    /// The length of a `DTLSPlaintext` header.
    static final int PLAINTEXT_HEADER_LENGTH = 13;

    /// The length of the unified header this layer writes: flags, 16-bit sequence number and length.
    static final int UNIFIED_HEADER_LENGTH = 5;

    /// The largest plaintext a record carries.
    static final int MAX_PLAINTEXT = 1 << 14;

    /// The DTLS 1.3 records an epoch protects before the connection updates its keys: 2^23, half the hard limit.
    static final long KEY_UPDATE_RECORDS = 1L << 23;

    /// The DTLS 1.3 records an epoch may protect at most: 2^24, below the 2^24.5 confidentiality limit RFC 9147
    /// section 4.5.3 sets for AES-GCM, the tightest of the three AEADs.
    static final long MAX_RECORDS_13 = 1L << 24;

    /// The DTLS 1.2 records an epoch may protect at most: its 48-bit sequence number never wraps (RFC 6347 section
    /// 4.1).
    static final long MAX_RECORDS_12 = 1L << 48;

    /// The epoch 0 records a server keeps available after its initial `ServerHello`: far more than its handshake
    /// flights and their retransmissions take.
    static final long EPOCH_0_RESERVE = 1L << 20;

    /// The records that may fail authentication with one DTLS 1.3 key: 2^36, the integrity limit RFC 9147 section
    /// 4.5.3 sets for AES-GCM and ChaCha20-Poly1305. DTLS 1.2 sets none (RFC 6347 section 4.1.2.7 discards such
    /// records), so it applies to DTLS 1.3 read epochs only.
    static final long INTEGRITY_LIMIT = 1L << 36;

    /// One decoded and authenticated record.
    ///
    /// @param type     the content type, the inner one for DTLS 1.3 ciphertext
    /// @param epoch    the epoch
    /// @param sequence the sequence number
    /// @param payload  the plaintext payload: a heap buffer at position `0` of a fresh array that nothing else
    ///                 references, whose limit is the payload length, so the layer above may parse it in place or
    ///                 take it over; bytes past the limit (a DTLS 1.3 record's content type and padding) are not part
    ///                 of it
    record Record(int type, long epoch, long sequence, ByteBuffer payload) {
        /// {@return a reader over the payload, which it does not copy}
        TlsReader reader() {
            return new TlsReader(payload.array(), 0, payload.limit());
        }
    }

    /// Guards the write epochs, their sequence numbers and the ciphers that seal with them.
    private final ReentrantLock writeLock = new ReentrantLock();

    /// The keys and sequence numbers of the write epochs, by epoch.
    private final Map<Long, WriteState> writeStates = new HashMap<>();

    /// The keys and replay windows of the read epochs, by epoch.
    private final Map<Long, ReadState> readStates = new HashMap<>();

    /// The newest installed DTLS 1.3 read epoch for each value of its low two bits, the only bits of the epoch a
    /// unified header carries, or `-1` for none; kept in step with [#readStates] so a record selects its epoch without
    /// walking the map.
    private final long[] newestRead13ByLowBits = {-1, -1, -1, -1};

    /// The unified header of the DTLS 1.3 record being opened, unmasked: the additional data of its AEAD.
    private final byte[] unmaskedHeader = new byte[UNIFIED_HEADER_LENGTH];

    /// The record the last decode of one record produced, `null` when it produced none; handed on and cleared before
    /// the next record is decoded.
    private Record decodedRecord;

    /// The negotiated version, `null` until the `ServerHello`; it decides the format of protected records.
    private DtlsVersion version;

    /// The records dropped since creation.
    private long dropped;

    /// The records that failed authentication since creation, in every epoch, kept for statistics only: the integrity
    /// limit counts the failures of each key (RFC 9147 section 4.5.3), in [ReadState].
    private long authenticationFailures;

    /// The DTLS 1.3 records after which an epoch should be replaced, [#KEY_UPDATE_RECORDS] except in tests.
    private long keyUpdateRecords = KEY_UPDATE_RECORDS;

    /// The DTLS 1.3 records an epoch may protect, [#MAX_RECORDS_13] except in tests.
    private long maxRecords13 = MAX_RECORDS_13;

    /// The authentication failures one DTLS 1.3 key tolerates, [#INTEGRITY_LIMIT] except in tests.
    private long integrityLimit = INTEGRITY_LIMIT;

    /// The content types epoch 0 still accepts: every type until the handshake completes, then only `handshake` for
    /// DTLS 1.2 (the peer repeating its last flight is the trigger to retransmit this side's) and nothing for DTLS 1.3.
    private EpochZero epochZero = EpochZero.ALL;

    /// What epoch 0, whose records carry no authentication, still accepts.
    enum EpochZero {
        /// Every content type, during the handshake.
        ALL,

        /// Only `handshake` records, after a DTLS 1.2 handshake.
        HANDSHAKE_ONLY,

        /// Nothing, after a DTLS 1.3 handshake.
        NONE
    }

    /// Creates a record layer with only the plaintext epoch 0 in both directions.
    RecordLayer() {
        writeStates.put(0L, new WriteState(null, null));
        readStates.put(0L, new ReadState(null, null));
    }

    /// Sets the negotiated version.
    ///
    /// @param version the version
    void setVersion(DtlsVersion version) {
        this.version = version;
    }

    /// Installs the protection of a DTLS 1.2 write epoch.
    ///
    /// @param epoch  the epoch
    /// @param cipher the protection
    void installWrite(long epoch, Dtls12RecordCipher cipher) {
        writeLock.lock();
        try {
            writeStates.put(epoch, new WriteState(cipher, null));
        } finally {
            writeLock.unlock();
        }
    }

    /// Installs the protection of a DTLS 1.3 write epoch.
    ///
    /// @param epoch  the epoch
    /// @param cipher the protection
    void installWrite(long epoch, Dtls13RecordCipher cipher) {
        writeLock.lock();
        try {
            writeStates.put(epoch, new WriteState(null, cipher));
        } finally {
            writeLock.unlock();
        }
    }

    /// Installs the protection of a DTLS 1.2 read epoch.
    ///
    /// @param epoch  the epoch
    /// @param cipher the protection
    void installRead(long epoch, Dtls12RecordCipher cipher) {
        readStates.put(epoch, new ReadState(cipher, null));
        indexReadEpochs13();
    }

    /// Installs the protection of a DTLS 1.3 read epoch.
    ///
    /// @param epoch  the epoch
    /// @param cipher the protection
    void installRead(long epoch, Dtls13RecordCipher cipher) {
        readStates.put(epoch, new ReadState(null, cipher));
        indexReadEpochs13();
    }

    /// Recomputes [#newestRead13ByLowBits] after the read epochs changed.
    private void indexReadEpochs13() {
        Arrays.fill(newestRead13ByLowBits, -1);
        for (var entry : readStates.entrySet()) {
            var epoch = entry.getKey();
            var bits = (int) (epoch & 3);
            if (entry.getValue().cipher13 != null && epoch > newestRead13ByLowBits[bits]) {
                newestRead13ByLowBits[bits] = epoch;
            }
        }
    }

    /// Restricts what epoch 0 accepts once the handshake completed: after it, an unauthenticated record must not
    /// change the state of the association.
    ///
    /// @param accepted what epoch 0 still accepts
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    void restrictEpochZero(EpochZero accepted) {
        epochZero = accepted;
    }

    /// Counts a record dropped above the record layer, such as a malformed handshake fragment of epoch 0.
    void countDropped() {
        dropped++;
    }

    /// Forgets read epochs below `epoch`, except epoch 0, once records of a newer one authenticated, and zeroes the
    /// DTLS 1.3 keys they held.
    ///
    /// @param epoch the oldest epoch to keep
    void dropReadEpochsBelow(long epoch) {
        readStates.entrySet().removeIf(entry -> {
            if (entry.getKey() == 0 || entry.getKey() >= epoch) {
                return false;
            }
            if (entry.getValue().cipher13 != null) {
                entry.getValue().cipher13.destroy();
            }
            return true;
        });
        indexReadEpochs13();
    }

    /// Forgets DTLS 1.3 write epochs below `epoch`, except epoch 0, and zeroes the keys they held.
    ///
    /// Called once nothing can be sent in them again: the handshake epoch once the last handshake flight is
    /// acknowledged, and an application epoch once the `KeyUpdate` that replaced it is. Without it, every key update
    /// the peer requests would keep one more epoch's keys for the life of the association.
    ///
    /// @param epoch the oldest epoch to keep, the current write epoch
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    void retireWriteEpochsBelow(long epoch) {
        writeLock.lock();
        try {
            writeStates.entrySet().removeIf(entry -> {
                if (entry.getKey() == 0 || entry.getKey() >= epoch || entry.getValue().cipher13 == null) {
                    return false;
                }
                entry.getValue().cipher13.destroy();
                return true;
            });
        } finally {
            writeLock.unlock();
        }
    }

    /// {@return the number of write epochs installed, epoch 0 included}
    int writeEpochCount() {
        writeLock.lock();
        try {
            return writeStates.size();
        } finally {
            writeLock.unlock();
        }
    }

    /// {@return the number of read epochs installed, epoch 0 included}
    int readEpochCount() {
        return readStates.size();
    }

    /// {@return whether a read epoch is installed}
    ///
    /// @param epoch the epoch
    boolean hasReadEpoch(long epoch) {
        return readStates.containsKey(epoch);
    }

    /// {@return whether a write epoch is installed}
    ///
    /// @param epoch the epoch
    boolean hasWriteEpoch(long epoch) {
        writeLock.lock();
        try {
            return writeStates.containsKey(epoch);
        } finally {
            writeLock.unlock();
        }
    }

    /// {@return the bytes a record of an epoch adds around its payload}
    ///
    /// @param epoch the epoch
    int overhead(long epoch) {
        WriteState state;
        writeLock.lock();
        try {
            state = writeStates.get(epoch);
        } finally {
            writeLock.unlock();
        }
        if (state == null || (state.cipher12 == null && state.cipher13 == null)) {
            return PLAINTEXT_HEADER_LENGTH;
        }
        if (state.cipher12 != null) {
            return PLAINTEXT_HEADER_LENGTH + state.cipher12.overhead();
        }
        return UNIFIED_HEADER_LENGTH + 1 + Aead.TAG_LENGTH;
    }

    /// Encodes one record in an epoch, advancing its sequence number.
    ///
    /// @param type          the content type
    /// @param epoch         the write epoch, which must be installed
    /// @param payload       the plaintext payload
    /// @param recordVersion the version of a `DTLSPlaintext` header; ignored for DTLS 1.3 ciphertext
    /// @return the encoded record and its record number
    /// @throws DtlsException if protection fails
    EncodedRecord encode(int type, long epoch, byte[] payload, int recordVersion) throws DtlsException {
        var encoded = encodeIfInstalled(type, epoch, payload, recordVersion);
        if (encoded == null) {
            throw new DtlsException(DtlsAlert.INTERNAL_ERROR, "write epoch " + epoch + " is not installed");
        }
        return encoded;
    }

    /// Encodes one record in an epoch, advancing its sequence number, unless the epoch is not installed: a sender
    /// that read the write epoch without the connection's lock may find it retired by a key update in the meantime,
    /// and encodes again in the current one.
    ///
    /// @param type          the content type
    /// @param epoch         the write epoch
    /// @param payload       the plaintext payload
    /// @param recordVersion the version of a `DTLSPlaintext` header; ignored for DTLS 1.3 ciphertext
    /// @return the encoded record and its record number, or `null` if the epoch is not installed
    /// @throws DtlsException if protection fails
    EncodedRecord encodeIfInstalled(int type, long epoch, byte[] payload, int recordVersion) throws DtlsException {
        writeLock.lock();
        try {
            var state = writeStates.get(epoch);
            if (state == null) {
                return null;
            }
            var limit = state.cipher13 != null ? maxRecords13 : MAX_RECORDS_12;
            if (state.nextSequence >= limit) {
                throw new DtlsException(DtlsAlert.INTERNAL_ERROR, "write epoch " + epoch + " protected its last record");
            }
            var sequence = state.nextSequence++;
            if (state.cipher13 != null) {
                return new EncodedRecord(encode13(state.cipher13, type, epoch, sequence, payload), epoch, sequence);
            }
            return encode12(state, type, epoch, sequence, payload, recordVersion);
        } finally {
            writeLock.unlock();
        }
    }

    /// Encodes one epoch 0 plaintext record with a sequence number chosen by the caller, leaving the epoch's next
    /// sequence number where it was.
    ///
    /// A DTLS 1.2 `HelloVerifyRequest` repeats the record sequence number of the `ClientHello` it answers (RFC 6347
    /// section 4.2.1). That number comes from an unauthenticated record, and a stateless server keeps nothing of a
    /// hello it answers with a cookie, so it never moves the numbers later records of the epoch take.
    ///
    /// @param type          the content type
    /// @param payload       the payload
    /// @param recordVersion the version of the `DTLSPlaintext` header
    /// @param sequence      the sequence number, below 2^48
    /// @return the encoded record and its record number
    /// @throws DtlsException if the sequence number does not fit the header
    /// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
    EncodedRecord encodePlaintextAt(int type, byte[] payload, int recordVersion, long sequence) throws DtlsException {
        if (sequence < 0 || sequence >= MAX_RECORDS_12) {
            throw new DtlsException(DtlsAlert.INTERNAL_ERROR, "record sequence number " + sequence + " out of range");
        }
        writeLock.lock();
        try {
            return encode12(writeStates.get(0L), type, 0, sequence, payload, recordVersion);
        } finally {
            writeLock.unlock();
        }
    }

    /// Moves the next epoch 0 sequence number up to the record sequence number of the `ClientHello` a server accepted,
    /// so its initial `ServerHello` repeats that number as RFC 6347 section 4.2.1 requires and never collides with a
    /// `HelloVerifyRequest` it sent before.
    ///
    /// A number that would leave fewer than [#EPOCH_0_RESERVE] records for the rest of the epoch is ignored: the
    /// record carrying it is unauthenticated, and the server's own flights must still fit the epoch.
    ///
    /// @param sequence the record sequence number of the accepted `ClientHello`
    /// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
    void continuePlaintextAt(long sequence) {
        if (sequence < 0 || sequence > MAX_RECORDS_12 - EPOCH_0_RESERVE) {
            return;
        }
        writeLock.lock();
        try {
            var state = writeStates.get(0L);
            state.nextSequence = Math.max(state.nextSequence, sequence);
        } finally {
            writeLock.unlock();
        }
    }

    /// Encodes one record under the 13-byte header, plaintext or DTLS 1.2 protected.
    private static EncodedRecord encode12(WriteState state, int type, long epoch, long sequence, byte[] payload,
                                          int recordVersion) throws DtlsException {
        // The header and the protected fragment are written into one array of the record's size
        var fragmentLength = state.cipher12 == null ? payload.length : state.cipher12.overhead() + payload.length;
        var record = new byte[PLAINTEXT_HEADER_LENGTH + fragmentLength];
        record[0] = (byte) type;
        record[1] = (byte) (recordVersion >>> 8);
        record[2] = (byte) recordVersion;
        record[3] = (byte) (epoch >>> 8);
        record[4] = (byte) epoch;
        for (var index = 0; index < 6; index++) {
            record[5 + index] = (byte) (sequence >>> (40 - 8 * index));
        }
        record[11] = (byte) (fragmentLength >>> 8);
        record[12] = (byte) fragmentLength;
        if (state.cipher12 == null) {
            System.arraycopy(payload, 0, record, PLAINTEXT_HEADER_LENGTH, payload.length);
        } else {
            state.cipher12.sealInto(epoch << 48 | sequence, type, recordVersion, payload, record,
                    PLAINTEXT_HEADER_LENGTH);
        }
        return new EncodedRecord(record, epoch, sequence);
    }

    /// An encoded record with its record number.
    ///
    /// @param bytes    the record bytes
    /// @param epoch    the epoch
    /// @param sequence the sequence number
    record EncodedRecord(byte[] bytes, long epoch, long sequence) {
    }

    /// Receives the records of a datagram one at a time.
    @FunctionalInterface
    interface RecordHandler {
        /// Handles one authenticated record.
        ///
        /// @param record the record
        /// @throws IOException if handling fails, which stops decoding the datagram
        void handle(Record record) throws IOException;
    }

    /// Decodes and authenticates the records of one datagram, handing each to `handler` before decoding the next, so
    /// keys a record installs apply to the records after it in the same datagram.
    ///
    /// @param datagram the datagram
    /// @param handler  the handler of each authenticated record
    /// @throws IOException if the handler fails
    void decode(byte[] datagram, RecordHandler handler) throws IOException {
        decode(datagram, 0, datagram.length, handler);
    }

    /// Decodes and authenticates the records of a datagram held in part of an array, handing each to `handler`
    /// before decoding the next.
    ///
    /// No record keeps a reference to `source`: every payload is a copy or the output of decryption, so the array may
    /// be reused once this method returns.
    ///
    /// @param source  the array holding the datagram
    /// @param offset  the first byte of the datagram
    /// @param length  the datagram length
    /// @param handler the handler of each authenticated record
    /// @throws IOException if the handler fails
    void decode(byte[] source, int offset, int length, RecordHandler handler) throws IOException {
        var end = offset + length;
        while (offset < end) {
            var first = source[offset] & 0xFF;
            int consumed;
            if ((first & 0xE0) == 0x20) {
                consumed = decode13(source, offset, end);
            } else {
                consumed = decodePlaintextHeader(source, offset, end);
            }
            // taken before the handler runs, which may decode another datagram on this thread
            var record = decodedRecord;
            decodedRecord = null;
            if (consumed <= 0) {
                dropped++;
                break;
            }
            offset += consumed;
            if (record != null) {
                handler.handle(record);
            }
        }
    }

    /// {@return whether a DTLS 1.3 write epoch has protected enough records that its keys should be updated}
    ///
    /// @param epoch the epoch
    boolean needsKeyUpdate(long epoch) {
        writeLock.lock();
        try {
            var state = writeStates.get(epoch);
            return state != null && state.cipher13 != null && state.nextSequence >= keyUpdateRecords;
        } finally {
            writeLock.unlock();
        }
    }

    /// {@return whether the records that failed authentication with a DTLS 1.3 read epoch's key reached the integrity
    /// limit; always `false` for a DTLS 1.2 or plaintext epoch, and for one that is not installed}
    ///
    /// @param epoch the read epoch
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    boolean integrityLimitReached(long epoch) {
        var state = readStates.get(epoch);
        return state != null && state.cipher13 != null && state.failures >= integrityLimit;
    }

    /// {@return whether the records that failed authentication with a DTLS 1.3 read epoch's key reached half the
    /// integrity limit, the point at which the peer is asked to update its keys so the limit is never reached}
    ///
    /// @param epoch the read epoch
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    boolean integrityUpdateDue(long epoch) {
        var state = readStates.get(epoch);
        return state != null && state.cipher13 != null && state.failures >= integrityLimit / 2;
    }

    /// {@return the newest installed DTLS 1.3 read epoch, the one whose key the peer currently protects with, or `-1`
    /// before any is installed}
    long newestReadEpoch13() {
        var newest = -1L;
        for (var epoch : newestRead13ByLowBits) {
            newest = Math.max(newest, epoch);
        }
        return newest;
    }

    /// Forgets the DTLS 1.3 read epochs below `epoch` whose key reached the integrity limit: RFC 9147 section 4.5.3
    /// lets an endpoint drop keys it has replaced at the limit instead of closing the connection. Their records are
    /// dropped from then on without being authenticated.
    ///
    /// @param epoch the current read epoch, which is kept whatever its failures
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    void dropExhaustedReadEpochsBelow(long epoch) {
        var removed = readStates.entrySet().removeIf(entry -> entry.getKey() < epoch
                && entry.getValue().cipher13 != null && entry.getValue().failures >= integrityLimit);
        if (removed) {
            indexReadEpochs13();
        }
    }

    /// Lowers the record and integrity limits, so tests reach them.
    ///
    /// @param keyUpdateRecords the records after which a DTLS 1.3 epoch should be replaced
    /// @param maxRecords13     the records a DTLS 1.3 epoch may protect
    /// @param integrityLimit   the authentication failures one DTLS 1.3 key tolerates
    void limitsForTesting(long keyUpdateRecords, long maxRecords13, long integrityLimit) {
        this.keyUpdateRecords = keyUpdateRecords;
        this.maxRecords13 = maxRecords13;
        this.integrityLimit = integrityLimit;
    }

    /// {@return the records dropped since creation}
    long dropped() {
        return dropped;
    }

    /// {@return the records that failed authentication since creation, in every epoch}
    long authenticationFailures() {
        return authenticationFailures;
    }

    /// {@return the records that failed authentication with the key of a read epoch, `0` when it is not installed}
    ///
    /// @param epoch the read epoch
    long authenticationFailures(long epoch) {
        var state = readStates.get(epoch);
        return state == null ? 0 : state.failures;
    }

    /// Encodes one DTLS 1.3 ciphertext record into one array of the record's size: the unified header, then the
    /// `DTLSInnerPlaintext` sealed in place, after which the record number in the header is masked.
    private byte[] encode13(Dtls13RecordCipher cipher, int type, long epoch, long sequence, byte[] payload)
            throws DtlsException {
        var innerLength = payload.length + 1;
        var length = innerLength + Aead.TAG_LENGTH;
        var record = new byte[UNIFIED_HEADER_LENGTH + length];
        record[0] = (byte) (0x2C | (epoch & 3));
        record[1] = (byte) (sequence >>> 8);
        record[2] = (byte) sequence;
        record[3] = (byte) (length >>> 8);
        record[4] = (byte) length;
        System.arraycopy(payload, 0, record, UNIFIED_HEADER_LENGTH, payload.length);
        record[UNIFIED_HEADER_LENGTH + payload.length] = (byte) type;
        cipher.sealInPlace(sequence, record, UNIFIED_HEADER_LENGTH, innerLength);
        var mask = cipher.mask(record, UNIFIED_HEADER_LENGTH);
        record[1] ^= (byte) (mask >>> 8);
        record[2] ^= (byte) mask;
        return record;
    }

    /// Decodes one record with a 13-byte header at `offset` into [#decodedRecord], which stays `null` when the record
    /// is dropped.
    ///
    /// @return the bytes consumed, or `0` when the rest of the datagram must be dropped
    private int decodePlaintextHeader(byte[] datagram, int offset, int end) {
        if (end - offset < PLAINTEXT_HEADER_LENGTH) {
            return 0;
        }
        var type = datagram[offset] & 0xFF;
        if (type < CHANGE_CIPHER_SPEC || type > ACK || type == 24 || type == 25) {
            return 0;
        }
        var recordVersion = (datagram[offset + 1] & 0xFF) << 8 | (datagram[offset + 2] & 0xFF);
        var epoch = (long) ((datagram[offset + 3] & 0xFF) << 8 | (datagram[offset + 4] & 0xFF));
        var sequence = 0L;
        for (var index = 5; index < 11; index++) {
            sequence = sequence << 8 | (datagram[offset + index] & 0xFF);
        }
        var length = (datagram[offset + 11] & 0xFF) << 8 | (datagram[offset + 12] & 0xFF);
        if (length > end - offset - PLAINTEXT_HEADER_LENGTH) {
            return 0;
        }
        var total = PLAINTEXT_HEADER_LENGTH + length;
        if ((recordVersion & 0xFF00) != 0xFE00) {
            dropped++;
            return total;
        }
        if (epoch == 0 && (epochZero == EpochZero.NONE || (epochZero == EpochZero.HANDSHAKE_ONLY && type != HANDSHAKE))) {
            dropped++;
            return total;
        }
        var state = readStates.get(epoch);
        if (state == null || state.cipher13 != null || (epoch != 0 && state.cipher12 == null)) {
            dropped++;
            return total;
        }
        // Epoch 0 carries no authentication, so its records never move a replay window (RFC 6347 section 4.1.2.6,
        // RFC 9147 section 4.5.1): one forged record with a high sequence number would otherwise make every genuine
        // hello stale. Repeated handshake messages are recognised by their message sequence number instead. A
        // protected record already received, or left of the window, is dropped before it is opened, and the window
        // moves only once the record authenticates.
        if (epoch != 0 && !state.window.isFresh(sequence)) {
            dropped++;
            return total;
        }
        byte[] payload;
        if (state.cipher12 == null) {
            payload = Arrays.copyOfRange(datagram, offset + PLAINTEXT_HEADER_LENGTH, offset + total);
        } else {
            try {
                payload = state.cipher12.open(epoch << 48 | sequence, type, recordVersion, datagram,
                        offset + PLAINTEXT_HEADER_LENGTH, length);
            } catch (DtlsException exception) {
                dropped++;
                authenticationFailures++;
                state.failures++;
                return total;
            }
        }
        if (payload.length > MAX_PLAINTEXT) {
            dropped++;
            return total;
        }
        if (epoch != 0) {
            state.window.mark(sequence);
        }
        decodedRecord = new Record(type, epoch, sequence, ByteBuffer.wrap(payload));
        return total;
    }

    /// Decodes one DTLS 1.3 ciphertext record at `offset` into [#decodedRecord], which stays `null` when the record
    /// is dropped.
    ///
    /// @return the bytes consumed, or `0` when the rest of the datagram must be dropped
    private int decode13(byte[] datagram, int offset, int end) {
        var flags = datagram[offset] & 0xFF;
        if ((flags & 0x10) != 0) {
            return 0;
        }
        var sequenceLength = (flags & 0x08) != 0 ? 2 : 1;
        var lengthPresent = (flags & 0x04) != 0;
        var headerLength = 1 + sequenceLength + (lengthPresent ? 2 : 0);
        if (end - offset < headerLength) {
            return 0;
        }
        int length;
        if (lengthPresent) {
            var at = offset + 1 + sequenceLength;
            length = (datagram[at] & 0xFF) << 8 | (datagram[at + 1] & 0xFF);
            if (length > end - offset - headerLength) {
                return 0;
            }
        } else {
            length = end - offset - headerLength;
        }
        var total = headerLength + length;
        if (version != DtlsVersion.DTLS_1_3 || length < Dtls13RecordCipher.MASK_SAMPLE) {
            dropped++;
            return total;
        }
        var epoch = selectEpoch(flags & 3);
        if (epoch < 0) {
            dropped++;
            return total;
        }
        var state = readStates.get(epoch);
        var ciphertextOffset = offset + headerLength;
        try {
            var mask = state.cipher13.mask(datagram, ciphertextOffset);
            var header = unmaskedHeader;
            System.arraycopy(datagram, offset, header, 0, headerLength);
            header[1] ^= (byte) (mask >>> 8);
            var low = header[1] & 0xFF;
            if (sequenceLength == 2) {
                header[2] ^= (byte) mask;
                low = low << 8 | (header[2] & 0xFF);
            }
            var sequence = reconstruct(state.window.highest() + 1, low, sequenceLength * 8);
            if (sequence < 0 || !state.window.isFresh(sequence)) {
                dropped++;
                return total;
            }
            var inner = state.cipher13.open(sequence, header, headerLength, datagram, ciphertextOffset, length);
            var last = inner.length - 1;
            while (last >= 0 && inner[last] == 0) {
                last--;
            }
            if (last < 0 || last > MAX_PLAINTEXT) {
                dropped++;
                return total;
            }
            state.window.mark(sequence);
            // the payload stays in the opened DTLSInnerPlaintext, limited to the content before its type byte
            decodedRecord = new Record(inner[last] & 0xFF, epoch, sequence, ByteBuffer.wrap(inner, 0, last));
        } catch (DtlsException exception) {
            dropped++;
            authenticationFailures++;
            state.failures++;
        }
        return total;
    }

    /// {@return the most recent installed DTLS 1.3 read epoch whose low two bits match, or `-1` for none}
    private long selectEpoch(int bits) {
        return newestRead13ByLowBits[bits];
    }

    /// {@return the full sequence number closest to `expected` whose low `bits` bits are `low`}
    ///
    /// @param expected the expected sequence number, one past the highest authenticated
    /// @param low      the received low bits
    /// @param bits     the number of received bits, 8 or 16
    static long reconstruct(long expected, long low, int bits) {
        var window = 1L << bits;
        var candidate = (expected & ~(window - 1)) | low;
        if (candidate - expected > window / 2 && candidate >= window) {
            candidate -= window;
        } else if (expected - candidate > window / 2) {
            candidate += window;
        }
        return candidate;
    }

    /// The protection and next sequence number of one write epoch.
    private static final class WriteState {
        /// The DTLS 1.2 protection, or `null`.
        private final Dtls12RecordCipher cipher12;

        /// The DTLS 1.3 protection, or `null`.
        private final Dtls13RecordCipher cipher13;

        /// The next sequence number.
        private long nextSequence;

        /// Creates a write state; both ciphers `null` for the plaintext epoch.
        private WriteState(Dtls12RecordCipher cipher12, Dtls13RecordCipher cipher13) {
            this.cipher12 = cipher12;
            this.cipher13 = cipher13;
        }
    }

    /// The protection and replay window of one read epoch.
    private static final class ReadState {
        /// The DTLS 1.2 protection, or `null`.
        private final Dtls12RecordCipher cipher12;

        /// The DTLS 1.3 protection, or `null`.
        private final Dtls13RecordCipher cipher13;

        /// The replay window.
        private final ReplayWindow window = new ReplayWindow();

        /// The records that failed authentication with this epoch's key.
        private long failures;

        /// Creates a read state; both ciphers `null` for the plaintext epoch.
        private ReadState(Dtls12RecordCipher cipher12, Dtls13RecordCipher cipher13) {
            this.cipher12 = cipher12;
            this.cipher13 = cipher13;
        }
    }
}

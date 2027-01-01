package com.github.auties00.parley.harness.matrix;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/// The DTLS 1.2 records of a datagram and the handshake flight each belongs to, read with the record layout of RFC
/// 6347 section 4.1 and the handshake header of section 4.2.2, written here with no code of Parley or of the peers:
/// what lets [MatrixLink] lose a flight by what it carries rather than by where in the stream its datagrams fall,
/// which depends on how each implementation packs its messages.
///
/// The flights are those of RFC 6347 section 4.2.4 (figure 1), numbered as there: the client sends 1 (`ClientHello`),
/// 3 (`ClientHello` with the cookie) and 5 (`Certificate`, `ClientKeyExchange`, `CertificateVerify`,
/// `ChangeCipherSpec`, `Finished`), the server 2 (`HelloVerifyRequest`), 4 (`ServerHello` to `ServerHelloDone`) and 6
/// (`NewSessionTicket`, `ChangeCipherSpec`, `Finished`). Without the cookie exchange there are no flights 2 and 3.
final class DtlsFlights {
    private DtlsFlights() {
    }

    /// The length of a DTLS record header (RFC 6347 section 4.1): type, version, epoch, sequence number, length.
    static final int RECORD_HEADER = 13;

    /// The length of a DTLS handshake header (RFC 6347 section 4.2.2): type, length, message_seq,
    /// fragment_offset, fragment_length.
    static final int HANDSHAKE_HEADER = 12;

    /// The `ContentType` of a `ChangeCipherSpec` record (RFC 5246 section 6.2.1).
    static final int CHANGE_CIPHER_SPEC = 20;

    /// The `ContentType` of a handshake record (RFC 5246 section 6.2.1).
    static final int HANDSHAKE = 22;

    /// The side that sends a record.
    enum Side {
        /// The DTLS client.
        CLIENT,
        /// The DTLS server.
        SERVER
    }

    /// The `HandshakeType` of a `ClientHello` (RFC 5246 section 7.4).
    static final int CLIENT_HELLO = 1;

    /// The `HandshakeType` of a `ServerHello` (RFC 5246 section 7.4).
    static final int SERVER_HELLO = 2;

    /// The `HandshakeType` of a `ServerKeyExchange` (RFC 5246 section 7.4).
    static final int SERVER_KEY_EXCHANGE = 12;

    /// The `HandshakeType` of a `CertificateVerify` (RFC 5246 section 7.4).
    static final int CERTIFICATE_VERIFY = 15;

    /// The `ExtensionType` of `extended_master_secret` (RFC 7627 section 5.1).
    static final int EXTENDED_MASTER_SECRET = 23;

    /// One fragment of a handshake message in an epoch-0 record.
    ///
    /// @param type       the `HandshakeType` (RFC 5246 section 7.4, RFC 6347 section 4.3.2)
    /// @param messageSeq the `message_seq`
    /// @param offset     the `fragment_offset`
    /// @param length     the `length` of the whole message
    /// @param body       the fragment's bytes of the message body
    record Fragment(int type, int messageSeq, int offset, int length, byte[] body) {
    }

    /// One record of a datagram.
    ///
    /// @param type      the `ContentType`
    /// @param epoch     the epoch
    /// @param bytes     the whole record, header included
    /// @param fragments the handshake fragments of an epoch-0 handshake record, in order; empty otherwise
    record Record(int type, int epoch, byte[] bytes, List<Fragment> fragments) {
        /// {@return the flight of RFC 6347 section 4.2.4 the record belongs to when `sender` sends it, or 0 for a
        /// record of no flight (application data, an alert)}
        int flight(Side sender) {
            if (type == CHANGE_CIPHER_SPEC || (type == HANDSHAKE && epoch > 0)) {
                return sender == Side.CLIENT ? 5 : 6;
            }
            if (type != HANDSHAKE || fragments.isEmpty()) {
                return 0;
            }
            var first = fragments.getFirst();
            return switch (sender) {
                case CLIENT -> switch (first.type()) {
                    // client_hello; RFC 6347 section 4.2.2: the ClientHello that answers a HelloVerifyRequest has
                    // message_seq 1
                    case 1 -> first.messageSeq() == 0 ? 1 : 3;
                    // certificate, certificate_verify, client_key_exchange
                    case 11, 15, 16 -> 5;
                    default -> 0;
                };
                case SERVER -> switch (first.type()) {
                    // hello_verify_request
                    case 3 -> 2;
                    // server_hello, certificate, server_key_exchange, certificate_request, server_hello_done
                    case 2, 11, 12, 13, 14 -> 4;
                    // new_session_ticket
                    case 4 -> 6;
                    default -> 0;
                };
            };
        }

        /// {@return what a retransmission of the record repeats: the `message_seq` and offset of its first fragment,
        /// or its type and epoch for a `ChangeCipherSpec` and an encrypted handshake record}
        String retransmissionKey() {
            if (!fragments.isEmpty()) {
                var first = fragments.getFirst();
                return "handshake/" + first.messageSeq() + "/" + first.offset();
            }
            return "record/" + type + "/" + epoch;
        }
    }

    /// {@return the records of a datagram, or empty when it is not a sequence of whole DTLS records}
    static Optional<List<Record>> records(byte[] datagram) {
        var records = new ArrayList<Record>();
        var at = 0;
        while (at < datagram.length) {
            if (datagram.length - at < RECORD_HEADER) {
                return Optional.empty();
            }
            var type = datagram[at] & 0xFF;
            var epoch = (int) ReferenceSrtp.readUnsigned(datagram, at + 3, 2);
            var length = (int) ReferenceSrtp.readUnsigned(datagram, at + 11, 2);
            var end = at + RECORD_HEADER + length;
            if (end > datagram.length) {
                return Optional.empty();
            }
            var fragments = new ArrayList<Fragment>();
            if (type == HANDSHAKE && epoch == 0) {
                var fragment = at + RECORD_HEADER;
                while (fragment < end) {
                    if (end - fragment < HANDSHAKE_HEADER) {
                        return Optional.empty();
                    }
                    var fragmentLength = (int) ReferenceSrtp.readUnsigned(datagram, fragment + 9, 3);
                    var bodyStart = fragment + HANDSHAKE_HEADER;
                    if (fragmentLength > end - bodyStart) {
                        return Optional.empty();
                    }
                    fragments.add(new Fragment(datagram[fragment] & 0xFF,
                            (int) ReferenceSrtp.readUnsigned(datagram, fragment + 4, 2),
                            (int) ReferenceSrtp.readUnsigned(datagram, fragment + 6, 3),
                            (int) ReferenceSrtp.readUnsigned(datagram, fragment + 1, 3),
                            java.util.Arrays.copyOfRange(datagram, bodyStart, bodyStart + fragmentLength)));
                    fragment += HANDSHAKE_HEADER + fragmentLength;
                }
                if (fragment != end) {
                    return Optional.empty();
                }
            }
            records.add(new Record(type, epoch, java.util.Arrays.copyOfRange(datagram, at, end),
                    List.copyOf(fragments)));
            at = end;
        }
        return Optional.of(records);
    }

    /// {@return the records of a datagram in a line of a failure message: content type, epoch, record sequence
    /// number and, for an epoch-0 handshake record, each fragment's type, `message_seq` and offset}
    static String describe(byte[] datagram) {
        var parsed = records(datagram);
        if (parsed.isEmpty()) {
            return "not DTLS records (" + datagram.length + " octets)";
        }
        var text = new StringBuilder();
        for (var record : parsed.get()) {
            if (!text.isEmpty()) {
                text.append(' ');
            }
            text.append(switch (record.type()) {
                case CHANGE_CIPHER_SPEC -> "ccs";
                case 21 -> "alert";
                case HANDSHAKE -> "hs";
                case 23 -> "data";
                default -> "type" + record.type();
            }).append('/').append(record.epoch()).append('#')
                    .append(ReferenceSrtp.readUnsigned(record.bytes(), 5, 6));
            for (var fragment : record.fragments()) {
                text.append('[').append(fragment.type()).append(" seq ").append(fragment.messageSeq())
                        .append(" at ").append(fragment.offset()).append(']');
            }
        }
        return text.toString();
    }

    /// What a loss plan loses of one side's records.
    enum Target {
        /// The first transmission of the flight numbered by [Plan#flight()].
        FLIGHT,
        /// The first `ChangeCipherSpec` record, alone.
        CHANGE_CIPHER_SPEC,
        /// The first record of epoch 1, the encrypted `Finished`, alone.
        FIRST_ENCRYPTED
    }

    /// A loss of one side's records.
    ///
    /// @param sender the side whose records are lost
    /// @param target what is lost
    /// @param flight the flight of a [Target#FLIGHT] loss, 0 for the others
    record Plan(Side sender, Target target, int flight) {
        /// {@return the plan's name in a case identifier}
        String name() {
            var side = sender == Side.CLIENT ? "client" : "server";
            return switch (target) {
                case FLIGHT -> "flight-" + flight + "-" + side;
                case CHANGE_CIPHER_SPEC -> "change-cipher-spec-" + side;
                case FIRST_ENCRYPTED -> "first-encrypted-" + side;
            };
        }

        /// {@return the plans of a DTLS 1.2 handshake: each flight lost once, and the `ChangeCipherSpec` and the
        /// first encrypted record of each side lost alone}
        static List<Plan> all(boolean cookie) {
            var plans = new ArrayList<Plan>();
            for (var flight : cookie ? List.of(1, 2, 3, 4, 5, 6) : List.of(1, 4, 5, 6)) {
                plans.add(new Plan(flight % 2 == 1 ? Side.CLIENT : Side.SERVER, Target.FLIGHT, flight));
            }
            for (var side : Side.values()) {
                plans.add(new Plan(side, Target.CHANGE_CIPHER_SPEC, 0));
                plans.add(new Plan(side, Target.FIRST_ENCRYPTED, 0));
            }
            return List.copyOf(plans);
        }
    }

    /// The path of one side's datagrams under a [Plan]: it drops the records the plan names on their first
    /// transmission and carries every other record, rebuilding a datagram from the records it keeps. Not
    /// thread-safe; one sender's datagrams reach it in order.
    static final class Losing implements MatrixLink.DtlsPath {
        private final Plan plan;
        private final Set<String> dropped = new HashSet<>();
        private boolean dropping;
        private boolean done;
        private int lost;

        Losing(Plan plan) {
            this.plan = plan;
        }

        /// {@return the records lost so far}
        int lost() {
            return lost;
        }

        @Override
        public List<byte[]> carry(byte[] datagram) {
            var parsed = records(datagram);
            if (parsed.isEmpty() || done) {
                return List.of(datagram);
            }
            var kept = new ArrayList<byte[]>();
            var changed = false;
            for (var record : parsed.get()) {
                if (!done && matches(record)) {
                    var key = record.retransmissionKey();
                    if (dropping && dropped.contains(key)) {
                        // the sender started the flight again: its retransmission goes through
                        done = true;
                        kept.add(record.bytes());
                        continue;
                    }
                    dropping = true;
                    dropped.add(key);
                    lost++;
                    changed = true;
                    if (plan.target() != Target.FLIGHT) {
                        done = true;
                    }
                    continue;
                }
                if (dropping && plan.target() == Target.FLIGHT && record.flight(plan.sender()) > plan.flight()) {
                    done = true;
                }
                kept.add(record.bytes());
            }
            if (!changed) {
                return List.of(datagram);
            }
            return kept.isEmpty() ? List.of() : List.of(ReferenceSrtp.concat(kept.toArray(byte[][]::new)));
        }

        private boolean matches(Record record) {
            return switch (plan.target()) {
                case FLIGHT -> record.flight(plan.sender()) == plan.flight();
                case CHANGE_CIPHER_SPEC -> record.type() == CHANGE_CIPHER_SPEC;
                case FIRST_ENCRYPTED -> record.epoch() > 0;
            };
        }
    }

    /// Counts the records a sender transmits again: those whose [Record#retransmissionKey()] it already sent in the
    /// same epoch. Not thread-safe; one sender's datagrams reach it in order.
    static final class Repeats {
        private final Set<String> sent = new HashSet<>();
        private int datagrams;
        private int repeated;

        /// Records a datagram.
        void observe(byte[] datagram) {
            datagrams++;
            var parsed = records(datagram);
            if (parsed.isEmpty()) {
                return;
            }
            for (var record : parsed.get()) {
                if (record.flight(Side.CLIENT) == 0 && record.flight(Side.SERVER) == 0) {
                    continue;
                }
                if (!sent.add(record.type() + "/" + record.epoch() + "/" + record.retransmissionKey())) {
                    repeated++;
                }
            }
        }

        /// {@return the datagrams observed}
        int datagrams() {
            return datagrams;
        }

        /// {@return the records observed that repeat one sent before}
        int repeated() {
            return repeated;
        }
    }

    /// The epoch-0 handshake messages one side sent, reassembled from their fragments by `message_seq`, offset and
    /// length (RFC 6347 section 4.2.3), so a check can read what a message says whatever way the sender fragmented
    /// it. A fragment that disagrees with the length seen first for its `message_seq` is ignored.
    static final class Messages {
        private final java.util.Map<Integer, Integer> types = new java.util.HashMap<>();
        private final java.util.Map<Integer, byte[]> bodies = new java.util.HashMap<>();
        private final java.util.Map<Integer, java.util.BitSet> filled = new java.util.HashMap<>();

        /// Records the handshake fragments of a datagram.
        synchronized void observe(byte[] datagram) {
            var parsed = records(datagram);
            if (parsed.isEmpty()) {
                return;
            }
            for (var record : parsed.get()) {
                for (var fragment : record.fragments()) {
                    var body = bodies.computeIfAbsent(fragment.messageSeq(), seq -> new byte[fragment.length()]);
                    if (body.length != fragment.length()
                            || fragment.offset() > body.length - fragment.body().length) {
                        continue;
                    }
                    types.putIfAbsent(fragment.messageSeq(), fragment.type());
                    System.arraycopy(fragment.body(), 0, body, fragment.offset(), fragment.body().length);
                    filled.computeIfAbsent(fragment.messageSeq(), seq -> new java.util.BitSet())
                            .set(fragment.offset(), fragment.offset() + fragment.body().length);
                }
            }
        }

        /// {@return the body of the complete message of `type` with the highest `message_seq`, or empty when none
        /// was sent whole}
        synchronized Optional<byte[]> last(int type) {
            var sequences = new ArrayList<>(types.keySet());
            sequences.sort(java.util.Comparator.reverseOrder());
            for (var sequence : sequences) {
                var body = bodies.get(sequence);
                if (types.get(sequence) == type && filled.get(sequence).cardinality() == body.length) {
                    return Optional.of(body.clone());
                }
            }
            return Optional.empty();
        }
    }

    /// {@return the extension types of a `ClientHello` or `ServerHello` body, or empty when the body does not parse}
    ///
    /// The layouts are those of RFC 5246 section 7.4.1.2 and 7.4.1.3, with the `cookie` field RFC 6347 section
    /// 4.2.1 adds to the `ClientHello`; a hello without an extensions block has none (RFC 5246 section 7.4.1.2).
    static Optional<Set<Integer>> helloExtensions(int type, byte[] body) {
        var at = 2 + 32;
        if (body.length < at + 1) {
            return Optional.empty();
        }
        at += 1 + (body[at] & 0xFF);
        if (type == CLIENT_HELLO) {
            if (body.length < at + 1) {
                return Optional.empty();
            }
            at += 1 + (body[at] & 0xFF);
            if (body.length < at + 2) {
                return Optional.empty();
            }
            at += 2 + (int) ReferenceSrtp.readUnsigned(body, at, 2);
            if (body.length < at + 1) {
                return Optional.empty();
            }
            at += 1 + (body[at] & 0xFF);
        } else {
            at += 3;
        }
        var extensions = new HashSet<Integer>();
        if (at == body.length) {
            return Optional.of(extensions);
        }
        if (body.length < at + 2) {
            return Optional.empty();
        }
        var end = at + 2 + (int) ReferenceSrtp.readUnsigned(body, at, 2);
        if (end != body.length) {
            return Optional.empty();
        }
        at += 2;
        while (at < end) {
            if (end - at < 4) {
                return Optional.empty();
            }
            extensions.add((int) ReferenceSrtp.readUnsigned(body, at, 2));
            at += 4 + (int) ReferenceSrtp.readUnsigned(body, at + 2, 2);
        }
        return at == end ? Optional.of(extensions) : Optional.empty();
    }

    /// {@return the `SignatureAndHashAlgorithm` a `CertificateVerify` or an ECDHE `ServerKeyExchange` body signs
    /// with, or empty when the body does not parse}
    ///
    /// A `CertificateVerify` starts with it (RFC 5246 sections 4.7 and 7.4.8); a `ServerKeyExchange` of an ECDHE
    /// suite carries it after the named curve and the public point (RFC 8422 section 5.4).
    static java.util.OptionalInt signatureScheme(int type, byte[] body) {
        var at = 0;
        if (type == SERVER_KEY_EXCHANGE) {
            // curve_type named_curve (3), then the NamedCurve and the length of the point
            if (body.length < 4 || (body[0] & 0xFF) != 3) {
                return java.util.OptionalInt.empty();
            }
            at = 4 + (body[3] & 0xFF);
        }
        if (body.length < at + 2) {
            return java.util.OptionalInt.empty();
        }
        return java.util.OptionalInt.of((int) ReferenceSrtp.readUnsigned(body, at, 2));
    }
}

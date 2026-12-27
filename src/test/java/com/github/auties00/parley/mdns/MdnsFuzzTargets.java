package com.github.auties00.parley.mdns;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/// The fuzz target of the multicast DNS message reader, which reads every datagram on the mDNS group that hides
/// host candidates behind `.local` names (`tools/fuzz/README.md`).
class MdnsFuzzTargets {
    /// Decodes one datagram. A decoded message must have the header of RFC 1035 section 4.1.1 with an `OPCODE` and
    /// an `RCODE` of zero, the only ones RFC 6762 sections 18.3 and 18.11 let a receiver act on, and every question
    /// and answer the header counts must equal the reading of [Rfc1035], written from RFC 1035 sections 4.1.2 to
    /// 4.1.4 and RFC 6762 sections 5.4 and 10.2: name, type, class, the unicast-response or cache-flush bit, TTL and
    /// record data.
    @FuzzTest
    void message(byte[] data) throws Exception {
        var run = Fuzz.start();
        var decoded = run.value("decode", MdnsFormatException.class, () -> MdnsMessage.decode(ByteBuffer.wrap(data)));
        if (decoded.isEmpty()) {
            return;
        }
        var message = decoded.get();
        run.require(data.length >= 12, () -> "decoded " + data.length + " bytes, shorter than the 12-byte header");
        var flags = (data[2] & 0xFF) << 8 | data[3] & 0xFF;
        run.require((flags >>> 11 & 0xF) == 0 && (flags & 0xF) == 0, () -> "decoded OPCODE " + (flags >>> 11 & 0xF)
                + " and RCODE " + (flags & 0xF) + " (RFC 6762 sections 18.3 and 18.11)");
        run.require(message.id() == ((data[0] & 0xFF) << 8 | data[1] & 0xFF), () -> "id " + message.id());
        run.require(message.response() == ((flags & 0x8000) != 0), () -> "QR " + message.response());
        var questions = (data[4] & 0xFF) << 8 | data[5] & 0xFF;
        var answers = (data[6] & 0xFF) << 8 | data[7] & 0xFF;
        run.require(message.questions().size() <= questions && message.answers().size() <= answers,
                () -> message.questions().size() + " questions and " + message.answers().size() + " answers for"
                        + " header counts " + questions + " and " + answers);
        var reference = Rfc1035.read(data);
        run.require(reference.failure() == null, () -> "decoded a message RFC 1035 refuses: " + reference.failure());
        run.require(reference.questions().equals(message.questions().stream().map(question -> new Rfc1035.Question(
                question.name(), question.type(), question.questionClass(), question.unicastResponse())).toList()),
                () -> "questions " + message.questions() + ", RFC 1035 reads " + reference.questions());
        var answers1035 = message.answers().stream().map(answer -> new Rfc1035.Record(answer.name(), answer.type(),
                answer.recordClass(), answer.cacheFlush(), answer.ttl(), java.util.HexFormat.of().formatHex(
                answer.data()))).toList();
        run.require(reference.answers().equals(answers1035), () -> "answers " + answers1035 + ", RFC 1035 reads "
                + reference.answers());
        message.toString();
        run.output("MdnsMessage");
        if (!message.questions().isEmpty()) {
            run.output("Question");
        }
        if (!message.answers().isEmpty()) {
            run.output("Answer");
        }
    }


    /// {@return the seeds: laid out by RFC 1035 section 4.1, a query for the A record of a `.local` name with the
    /// unicast-response bit of RFC 6762 section 5.4, and the response that answers it with the cache-flush bit of
    /// section 10.2 and a compressed name}
    static FuzzSeeds seeds() {
        var name = "0f 3666646234616530643438652d3031 05 6c6f63616c 00";
        return new FuzzSeeds()
                .add("message", "valid-Question.bin", FuzzSeeds.hex("0000 0000 0001 0000 0000 0000 " + name + " 0001 8001"))
                .add("message", "valid-Answer.bin", FuzzSeeds.hex("0000 8400 0000 0001 0000 0000 " + name
                        + " 0001 8001 00000078 0004 c0000201"))
                .add("message", "valid-MdnsMessage-compressed.bin", FuzzSeeds.hex("0000 8400 0001 0001 0000 0000 " + name
                        + " 0001 0001 c00c 0001 8001 00000078 0004 c0000201"))
                .add("message", "pointer-loop.bin", FuzzSeeds.hex("0000 0000 0001 0000 0000 0000 c00c 0001 0001"));
    }

    /// A reading of a DNS message written from RFC 1035 alone: the header (section 4.1.1), each question (4.1.2) and
    /// answer (4.1.3) the header counts, names of labels and compression pointers (4.1.4), and the top bit of the
    /// class, which RFC 6762 makes the unicast-response bit of a question (5.4) and the cache-flush bit of a record
    /// (10.2). Names are the labels' UTF-8 text (RFC 6762 section 16) joined by dots, lowercased for comparison,
    /// since DNS names compare without case (RFC 4343).
    ///
    /// @param questions the questions
    /// @param answers   the answers
    /// @param failure   why RFC 1035 refuses the message, or `null`
    record Rfc1035(List<Question> questions, List<Record> answers, String failure) {
        /// A question.
        record Question(String name, int type, int questionClass, boolean unicastResponse) {
        }

        /// A resource record, its data as hexadecimal.
        record Record(String name, int type, int recordClass, boolean cacheFlush, long ttl, String data) {
        }

        static Rfc1035 read(byte[] data) {
            var questions = new ArrayList<Question>();
            var answers = new ArrayList<Record>();
            try {
                var questionCount = u16(data, 4);
                var answerCount = u16(data, 6);
                var at = new int[]{12};
                for (var index = 0; index < questionCount; index++) {
                    var name = name(data, at);
                    var type = u16(data, at[0]);
                    var questionClass = u16(data, at[0] + 2);
                    at[0] += 4;
                    questions.add(new Question(name, type, questionClass & 0x7FFF, (questionClass & 0x8000) != 0));
                }
                for (var index = 0; index < answerCount; index++) {
                    var name = name(data, at);
                    var type = u16(data, at[0]);
                    var recordClass = u16(data, at[0] + 2);
                    var ttl = (long) u16(data, at[0] + 4) << 16 | u16(data, at[0] + 6);
                    var length = u16(data, at[0] + 8);
                    at[0] += 10;
                    if (at[0] + length > data.length) {
                        throw new IllegalStateException("RDATA runs past the message");
                    }
                    answers.add(new Record(name, type, recordClass & 0x7FFF, (recordClass & 0x8000) != 0, ttl,
                            java.util.HexFormat.of().formatHex(data, at[0], at[0] + length)));
                    at[0] += length;
                }
                return new Rfc1035(questions, answers, null);
            } catch (IllegalStateException exception) {
                return new Rfc1035(questions, answers, exception.getMessage());
            }
        }

        /// {@return the name at `at[0]`, with `at[0]` moved past it in the message (past the pointer when it ends in
        /// one)}
        private static String name(byte[] data, int[] at) {
            var labels = new ArrayList<String>();
            var position = at[0];
            var end = -1;
            var octets = 0;
            for (var hops = 0; ; ) {
                var length = u8(data, position);
                if ((length & 0xC0) == 0xC0) {
                    if (end < 0) {
                        end = position + 2;
                    }
                    if (++hops > data.length) {
                        throw new IllegalStateException("a compression loop");
                    }
                    position = (length & 0x3F) << 8 | u8(data, position + 1);
                    continue;
                }
                if ((length & 0xC0) != 0) {
                    throw new IllegalStateException("a label type RFC 1035 reserves");
                }
                octets += length + 1;
                if (octets > 255) {
                    throw new IllegalStateException("a name longer than 255 octets (RFC 1035 section 3.1)");
                }
                if (length == 0) {
                    at[0] = end < 0 ? position + 1 : end;
                    return String.join(".", labels).toLowerCase(java.util.Locale.ROOT);
                }
                if (position + 1 + length > data.length) {
                    throw new IllegalStateException("a label runs past the message");
                }
                labels.add(new String(data, position + 1, length, java.nio.charset.StandardCharsets.UTF_8));
                position += 1 + length;
            }
        }

        private static int u8(byte[] data, int at) {
            if (at < 0 || at >= data.length) {
                throw new IllegalStateException("the message ends at " + at);
            }
            return data[at] & 0xFF;
        }

        private static int u16(byte[] data, int at) {
            return u8(data, at) << 8 | u8(data, at + 1);
        }
    }
}

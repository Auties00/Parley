package com.github.auties00.parley.sdp;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;

import java.util.List;

/// The fuzz targets of the SDP reader, which reads every remote description (`tools/fuzz/README.md`).
class SdpFuzzTargets {
    /// The attributes the attribute target chooses among by its first byte, those Parley types (RFC 8866 and the
    /// documents of each attribute); a byte past the list reads the name from the input.
    static final List<String> ATTRIBUTES = List.of("rtpmap", "fmtp", "rtcp-fb", "extmap", "extmap-allow-mixed",
            "ssrc", "ssrc-group", "msid", "mid", "group", "rid", "simulcast", "ice-ufrag", "ice-pwd", "ice-options",
            "ice-lite", "candidate", "end-of-candidates", "fingerprint", "setup", "tls-id", "rtcp-mux",
            "rtcp-mux-only", "rtcp-rsize", "rtcp", "sctp-port", "max-message-size", "crypto", "cryptex", "sendrecv",
            "sendonly", "recvonly", "inactive", "bundle-only", "ptime", "maxptime", "ice-pacing", "remote-candidates");

    /// Parses a whole description, as UTF-8 text, and reads what negotiation reads of it; the only failure documented
    /// for its content is [SdpFormatException], which the reading after the parse never throws.
    @FuzzTest
    void description(byte[] data) throws Exception {
        var run = Fuzz.start();
        var text = FuzzBytes.of(data).text();
        var parsed = run.value("parse", SdpFormatException.class, () -> SessionDescription.parse(text));
        if (parsed.isEmpty()) {
            return;
        }
        var description = parsed.get();
        // what negotiation reads of a remote description: none of it may throw for its content
        description.typedAttributes().forEach(Object::toString);
        description.origin();
        description.bandwidths();
        description.bundleGroups();
        run.output("SessionDescription");
        for (var media : description.media()) {
            media.typedAttributes().forEach(Object::toString);
            media.mid();
            media.direction();
            media.bandwidths();
            media.connectionAddress();
            media.isRejected();
            description.direction(media);
            description.connectionAddress(media);
            run.output("MediaDescription");
        }
    }

    /// Parses one attribute line: the first byte chooses its name from [#ATTRIBUTES], the rest is its value after the
    /// colon. A value the attribute's grammar refuses becomes an invalid attribute, never an exception; a value
    /// that parses gives the typed attribute.
    @FuzzTest
    void attribute(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var choice = input.u8();
        var value = input.text();
        String text;
        if (choice < ATTRIBUTES.size()) {
            text = ATTRIBUTES.get(choice) + (value.isEmpty() ? "" : ":" + value);
        } else {
            text = value;
        }
        if (text.indexOf('\r') >= 0 || text.indexOf('\n') >= 0) {
            run.inapplicable("an attribute with a line break, which no SDP line holds");
            return;
        }
        var attribute = SdpAttribute.parse(text);
        attribute.toString();
        if (attribute instanceof SdpAttribute.Invalid) {
            // the parser keeps only the message of what it refused; the typed reading is run again for the exception
            Fuzz.checkCaught("SdpFuzzTargets.attribute", refusal(text));
        }
        if (attribute instanceof SdpAttribute.Invalid || attribute instanceof SdpAttribute.Other) {
            run.reject("attribute: " + attribute);
            return;
        }
        run.accept();
        run.output(attribute.getClass().getSimpleName());
    }


    /// {@return the seeds: the example description of RFC 8866 section 5, an offer of the shape browsers send (audio,
    /// video and a data channel in one BUNDLE group), and one value of each typed attribute taken from the document
    /// that defines it}
    static FuzzSeeds seeds() {
        var rfc8866 = """
                v=0\r
                o=jdoe 3724394400 3724394405 IN IP4 198.51.100.1\r
                s=Call to John Smith\r
                i=SDP Offer #1\r
                u=http://www.jdoe.example.com/home.html\r
                e=Jane Doe <jane@jdoe.example.com>\r
                p=+1 617 555-6011\r
                c=IN IP4 198.51.100.1\r
                t=0 0\r
                m=audio 49170 RTP/AVP 0\r
                m=audio 49180 RTP/AVP 0\r
                m=video 51372 RTP/AVP 99\r
                c=IN IP6 2001:db8::2\r
                a=rtpmap:99 h263-1998/90000\r
                """;
        var offer = """
                v=0\r
                o=- 4611731400430051336 2 IN IP4 127.0.0.1\r
                s=-\r
                t=0 0\r
                a=group:BUNDLE 0 1 2\r
                a=extmap-allow-mixed\r
                a=msid-semantic: WMS stream\r
                m=audio 9 UDP/TLS/RTP/SAVPF 111 0 126\r
                c=IN IP4 0.0.0.0\r
                a=rtcp:9 IN IP4 0.0.0.0\r
                a=ice-ufrag:4ZcD\r
                a=ice-pwd:2/1muCWoOi3uLifh0NuRHlTk\r
                a=ice-options:trickle\r
                a=fingerprint:sha-256 7B:8B:F0:65:5F:78:E2:51:3B:AC:6F:F3:3F:46:1B:35:DC:B8:5F:64:1A:24:C2:43:F0:A1:58:D0:A1:2C:19:08\r
                a=setup:actpass\r
                a=mid:0\r
                a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r
                a=sendrecv\r
                a=msid:stream audio\r
                a=rtcp-mux\r
                a=rtpmap:111 opus/48000/2\r
                a=rtcp-fb:111 transport-cc\r
                a=fmtp:111 minptime=10;useinbandfec=1\r
                a=rtpmap:0 PCMU/8000\r
                a=rtpmap:126 telephone-event/8000\r
                a=ssrc:1001 cname:abc\r
                a=candidate:1 1 udp 2122260223 192.0.2.10 54400 typ host generation 0\r
                m=video 9 UDP/TLS/RTP/SAVPF 96 97\r
                c=IN IP4 0.0.0.0\r
                a=mid:1\r
                a=sendrecv\r
                a=rtcp-mux\r
                a=rtcp-rsize\r
                a=rtpmap:96 VP8/90000\r
                a=rtcp-fb:96 nack\r
                a=rtcp-fb:96 nack pli\r
                a=rtcp-fb:96 ccm fir\r
                a=rtpmap:97 rtx/90000\r
                a=fmtp:97 apt=96\r
                a=ssrc-group:FID 2001 2002\r
                a=ssrc:2001 cname:abc\r
                a=ssrc:2002 cname:abc\r
                a=rid:h send\r
                a=rid:l send\r
                a=simulcast:send h;l\r
                m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r
                c=IN IP4 0.0.0.0\r
                a=mid:2\r
                a=sctp-port:5000\r
                a=max-message-size:262144\r
                """;
        var seeds = new FuzzSeeds()
                .add("description", "valid-SessionDescription-rfc8866.sdp", FuzzSeeds.utf8(rfc8866))
                .add("description", "valid-MediaDescription-offer.sdp", FuzzSeeds.utf8(offer))
                .add("description", "no-version.sdp", FuzzSeeds.utf8("o=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\n"));
        attribute(seeds, "rtpmap", "Rtpmap", "111 opus/48000/2");
        attribute(seeds, "fmtp", "Fmtp", "111 minptime=10;useinbandfec=1");
        attribute(seeds, "rtcp-fb", "RtcpFb", "96 nack pli");
        attribute(seeds, "extmap", "Extmap", "1/sendonly urn:ietf:params:rtp-hdrext:ssrc-audio-level vad=on");
        attribute(seeds, "ssrc", "Ssrc", "1001 cname:abc");
        attribute(seeds, "ssrc-group", "SsrcGroup", "FID 2001 2002");
        attribute(seeds, "msid", "Msid", "stream track");
        attribute(seeds, "group", "Group", "BUNDLE 0 1 2");
        attribute(seeds, "rid", "Rid", "1 send pt=96;max-width=1280");
        attribute(seeds, "simulcast", "Simulcast", "send 1;~2 recv 3");
        attribute(seeds, "fingerprint", "Fingerprint", "sha-256 7B:8B:F0:65:5F:78:E2:51:3B:AC:6F:F3:3F:46:1B:35:DC:B8:5F:64:1A:24:C2:43:F0:A1:58:D0:A1:2C:19:08");
        attribute(seeds, "setup", "Setup", "actpass");
        attribute(seeds, "rtcp", "Rtcp", "53020 IN IP4 126.16.64.4");
        attribute(seeds, "sctp-port", "SctpPort", "5000");
        attribute(seeds, "max-message-size", "MaxMessageSize", "262144");
        // RFC 4568 section 9.1, with the key of its example
        attribute(seeds, "crypto", "Crypto", "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:4");
        attribute(seeds, "ptime", "Ptime", "20");
        attribute(seeds, "ice-pacing", "IcePacing", "50");
        attribute(seeds, "remote-candidates", "RemoteCandidates", "1 192.0.2.3 45664 2 192.0.2.3 45665");
        attribute(seeds, "candidate", "Candidate", "1 1 UDP 2130706431 192.0.2.1 54321 typ host");
        attribute(seeds, "ice-options", "IceOptions", "trickle ice2");
        seeds.add("attribute", "named-in-the-input.bin", FuzzSeeds.concat(FuzzSeeds.u8(255), FuzzSeeds.utf8("x-custom:1")));
        return seeds;
    }

    private static void attribute(FuzzSeeds seeds, String name, String kind, String value) {
        seeds.add("attribute", "valid-" + kind + ".bin", FuzzSeeds.concat(FuzzSeeds.u8(ATTRIBUTES.indexOf(name)),
                FuzzSeeds.utf8(value)));
    }

    /// {@return the exception the typed reading of the attribute `text` throws, which [SdpAttribute#parse(String)]
    /// turns into an invalid attribute, or `null` when it throws none}
    private static Throwable refusal(String text) throws ReflectiveOperationException {
        var line = new SdpLine('a', text);
        var typed = SdpAttribute.class.getDeclaredMethod("parse", String.class, java.util.Optional.class);
        typed.setAccessible(true);
        try {
            typed.invoke(null, line.attributeName(), line.attributeValue());
            return null;
        } catch (java.lang.reflect.InvocationTargetException exception) {
            return exception.getCause();
        }
    }
}

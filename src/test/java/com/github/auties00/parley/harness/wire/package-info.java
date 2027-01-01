/// The wire tap: every datagram of a test written to a pcap, the intended value of what it carries written beside it
/// from the API inputs, and the capture read by tshark, whose every decoded field is compared with the intent and
/// never with Parley's own decoding.
///
/// # The API
///
/// | Type | Role |
/// |---|---|
/// | [com.github.auties00.parley.harness.wire.Capture] | the pcap and its sidecar of intents; taps for a datagram pair (SCTP) and a trace's network (UDP) |
/// | [com.github.auties00.parley.harness.wire.Intent] | an intended value: the units it selects and what each must hold, with the source of the values |
/// | [com.github.auties00.parley.harness.wire.Tshark] | the pinned dissector, a visible skip when missing and a failure where required |
/// | [com.github.auties00.parley.harness.wire.WireCheck] | the judgement of a capture: intents, rules, the dissector's own complaints, and the table of what was compared |
/// | [com.github.auties00.parley.harness.wire.WireDecode] | the units of a capture: STUN messages, SCTP chunks with their payloads |
/// | [com.github.auties00.parley.harness.wire.DcepRules] | the data channel rules of RFC 8831 and RFC 8832 on the wire |
/// | [com.github.auties00.parley.harness.wire.StunRules] | the connectivity check rules of RFC 8445, RFC 7675 and RFC 8489 on the wire: priority, integrity recomputed over the frame's bytes, tie-breaker, consent spacing |
///
/// Only plaintext is tapped: SCTP below DTLS through `SctpTransport.overDatagrams`, STUN on the network. RTP before
/// SRTP, mDNS, TURN ChannelData over TCP framing and RTCP are units still to add ([com.github.auties00.parley.harness.wire.WireDecode]).
package com.github.auties00.parley.harness.wire;

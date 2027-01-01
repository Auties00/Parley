package com.github.auties00.parley.harness.wire;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/// The rules of ICE connectivity checks on the wire, from RFC 8445, RFC 7675 and RFC 8489, over the `stun` units of a
/// capture: values a check must hold that are not a copy of an API input, so an intent cannot state them.
///
/// | Rule | Holds | Source |
/// |---|---|---|
/// | `stun.check-priority` | the `PRIORITY` of every check has the peer-reflexive type preference 110 in its top byte, `256 - 1` for component 1 in its low byte, and the local preference of the sender's candidate in between | RFC 8445 sections 5.1.2.1, 5.1.2.2 and 7.1.1 |
/// | `stun.message-integrity` | the `MESSAGE-INTEGRITY` tshark reads equals the HMAC-SHA1, keyed by the password RFC 8445 names, over the bytes of the frame up to the attribute, with the header length counting up to its end | RFC 8489 section 14.5, RFC 8445 section 7.2.2 |
/// | `stun.tie-breaker` | every check of one agent carries the role attribute with one tie-breaker, and the two agents' differ | RFC 8445 sections 6.1.1, 7.1.3 and 16.1 |
/// | `stun.consent-interval` | once the checklist's own checks are over, consecutive consent checks of one agent to its peer are 4 to 6 seconds apart | RFC 7675 section 5.1 |
///
/// A check is a Binding request (`stun.type` `0x0001`) carrying `USERNAME`. A unit's raw bytes come from the
/// [Capture] that wrote its frame, so the integrity is recomputed over what was on the wire, never over a message
/// Parley encoded again.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public final class StunRules {
    /// The type preference RFC 8445 section 5.1.2.2 recommends for peer-reflexive candidates, which section 7.1.1
    /// puts in every check's `PRIORITY`.
    static final long PEER_REFLEXIVE_TYPE_PREFERENCE = 110;

    /// The component of the agents' only component, RTP (RFC 8445 section 5.1.2.1: the low byte is 256 minus it).
    static final long COMPONENT = 1;

    /// `MESSAGE-INTEGRITY` (RFC 8489 section 18.3).
    private static final int MESSAGE_INTEGRITY = 0x0008;

    /// The length of a STUN header (RFC 8489 section 5).
    private static final int HEADER = 20;

    private StunRules() {
        throw new AssertionError("StunRules cannot be instantiated");
    }

    /// {@return the rule on the `PRIORITY` of checks}
    ///
    /// @param localPreferences the local preference of each sender's candidate, by its IP address as tshark writes
    ///                         `ip.src`: the middle 16 bits of the priority its candidate was signalled with
    public static WireCheck.Rule checkPriority(Map<String, Long> localPreferences) {
        return rule("stun.check-priority", "RFC 8445 sections 5.1.2.1, 5.1.2.2 and 7.1.1", units -> {
            var problems = new ArrayList<String>();
            var checks = checks(units);
            for (var unit : checks) {
                var value = unit.first("stun.att.priority").flatMap(WireDecode::number);
                if (value.isEmpty()) {
                    problems.add(unit + ": a check without PRIORITY");
                    continue;
                }
                var priority = value.get();
                if (priority >>> 24 != PEER_REFLEXIVE_TYPE_PREFERENCE) {
                    problems.add(unit + ": PRIORITY " + priority + " has the type preference " + (priority >>> 24)
                            + ", not the peer-reflexive " + PEER_REFLEXIVE_TYPE_PREFERENCE);
                }
                if ((priority & 0xFF) != 256 - COMPONENT) {
                    problems.add(unit + ": PRIORITY " + priority + " ends in " + (priority & 0xFF) + ", not "
                            + (256 - COMPONENT) + " for component " + COMPONENT);
                }
                var expected = localPreferences.get(unit.first("ip.src").orElse(""));
                if (expected != null && (priority >>> 8 & 0xFFFF) != expected) {
                    problems.add(unit + ": PRIORITY " + priority + " has the local preference "
                            + (priority >>> 8 & 0xFFFF) + ", not the " + expected + " of the sender's candidate");
                }
            }
            return new WireCheck.Verdict(checks.size(), problems);
        });
    }

    /// {@return the rule on `MESSAGE-INTEGRITY`}
    ///
    /// @param capture  the capture whose frames the units are, for their bytes
    /// @param password the password a unit must be keyed with, as RFC 8445 section 7.2.2 names it from the unit's
    ///                 sender, receiver and class, or empty for a unit the rule does not judge
    public static WireCheck.Rule messageIntegrity(Capture capture,
                                                  Function<WireDecode.Unit, Optional<String>> password) {
        return rule("stun.message-integrity", "RFC 8489 section 14.5, RFC 8445 section 7.2.2", units -> {
            var problems = new ArrayList<String>();
            var judged = 0;
            for (var unit : units) {
                if (!unit.kind().equals("stun") || unit.all("stun.att.type").stream()
                        .noneMatch(type -> WireCheck.same("0x0008", type))) {
                    continue;
                }
                var key = password.apply(unit);
                if (key.isEmpty()) {
                    continue;
                }
                judged++;
                var frame = (int) unit.number("frame.number");
                var expected = integrity(capture.payload(frame), key.get());
                if (expected.isEmpty()) {
                    problems.add(unit + ": no MESSAGE-INTEGRITY in the frame's bytes");
                    continue;
                }
                var read = unit.first("stun.att.hmac").orElse("(none)");
                if (!WireCheck.same(WireCheck.hex(expected.get()), read)) {
                    problems.add(unit + ": MESSAGE-INTEGRITY " + read + " is not the HMAC-SHA1 under the password "
                            + "RFC 8445 section 7.2.2 names, " + WireCheck.hex(expected.get()));
                }
            }
            return new WireCheck.Verdict(judged, problems);
        });
    }

    /// {@return the rule on the role attributes' tie-breakers}
    public static WireCheck.Rule tieBreaker() {
        return rule("stun.tie-breaker", "RFC 8445 sections 6.1.1, 7.1.3 and 16.1", units -> {
            var problems = new ArrayList<String>();
            var checks = checks(units);
            var bySender = new LinkedHashMap<String, LinkedHashSet<String>>();
            for (var unit : checks) {
                var values = unit.all("stun.att.tie-breaker");
                if (values.size() != 1) {
                    problems.add(unit + ": " + values.size() + " tie-breakers, not one role attribute");
                    continue;
                }
                bySender.computeIfAbsent(unit.first("ip.src").orElse(""), _ -> new LinkedHashSet<>())
                        .add(values.getFirst().replace(":", "").toLowerCase(java.util.Locale.ROOT));
            }
            for (var sender : bySender.entrySet()) {
                if (sender.getValue().size() != 1) {
                    problems.add("the checks of " + sender.getKey() + " carry " + sender.getValue().size()
                            + " tie-breakers, not the one the agent drew: " + sender.getValue());
                }
            }
            var all = bySender.values().stream().flatMap(java.util.Set::stream).toList();
            if (bySender.size() > 1 && new LinkedHashSet<>(all).size() < all.size()) {
                problems.add("two agents carry the same tie-breaker, which leaves a role conflict undecided: "
                        + bySender);
            }
            return new WireCheck.Verdict(checks.size(), problems);
        });
    }

    /// {@return the rule on the spacing of consent checks}
    ///
    /// @param sender    the IP address of the agent whose checks are judged
    /// @param receiver  the IP address of its peer
    /// @param after     the time from which every check is a consent check, in the capture's seconds: once the
    ///                  checklist's own checks, which end around the selection, are over
    /// @param minimum   the fewest intervals to judge: the capture's length after `after` over 6 s, less one
    public static WireCheck.Rule consentInterval(String sender, String receiver, double after, int minimum) {
        return rule("stun.consent-interval", "RFC 7675 section 5.1", units -> {
            var problems = new ArrayList<String>();
            var times = new ArrayList<Double>();
            var seen = new LinkedHashSet<String>();
            for (var unit : checks(units)) {
                if (!unit.first("ip.src").orElse("").equals(sender) || !unit.first("ip.dst").orElse("")
                        .equals(receiver)) {
                    continue;
                }
                var time = Double.parseDouble(unit.first("frame.time_epoch").orElse("NaN"));
                // a retransmission repeats its transaction, which counts once, at its first frame: one whose first
                // frame is a check of the checklist, before `after`, is no consent check however late it comes
                if (seen.add(unit.first("stun.id").orElse("")) && time > after) {
                    times.add(time);
                }
            }
            for (var index = 1; index < times.size(); index++) {
                var gap = times.get(index) - times.get(index - 1);
                // the capture's time stamps are microseconds
                if (gap < 4.0 - 1e-6 || gap > 6.0 + 1e-6) {
                    problems.add(String.format(java.util.Locale.ROOT, "consent checks of %s at %.6f s and %.6f s "
                            + "are %.3f s apart, not 4 to 6 s", sender, times.get(index - 1), times.get(index), gap));
                }
            }
            var judged = Math.max(0, times.size() - 1);
            if (judged < minimum) {
                problems.add(sender + " sent " + times.size() + " consent checks after " + after + " s, so " + judged
                        + " intervals, fewer than the " + minimum + " the capture's length holds");
            }
            return new WireCheck.Verdict(judged, problems);
        });
    }

    /// {@return the checks among the units: Binding requests carrying `USERNAME`}
    static List<WireDecode.Unit> checks(List<WireDecode.Unit> units) {
        return units.stream().filter(unit -> unit.kind().equals("stun")
                && unit.first("stun.type").flatMap(WireDecode::number).orElse(-1L) == 0x0001
                && !unit.all("stun.att.username").isEmpty()).toList();
    }

    /// {@return the MESSAGE-INTEGRITY RFC 8489 section 14.5 computes over a STUN message, or empty when it has none}:
    /// HMAC-SHA1 keyed by the password, as the short-term credential mechanism of section 9.1 keys it, over the
    /// message up to the attribute, with the header's length counting up to the attribute's end
    ///
    /// @param message  the message, as it was on the wire
    /// @param password the password, which the agents' are, ASCII and so unchanged by OpaqueString (RFC 8265)
    static Optional<byte[]> integrity(byte[] message, String password) {
        var offset = HEADER;
        var length = Math.min(message.length, HEADER + ((message[2] & 0xFF) << 8 | message[3] & 0xFF));
        while (offset + 4 <= length) {
            var type = (message[offset] & 0xFF) << 8 | message[offset + 1] & 0xFF;
            var attributeLength = (message[offset + 2] & 0xFF) << 8 | message[offset + 3] & 0xFF;
            if (type == MESSAGE_INTEGRITY) {
                var covered = message.clone();
                var counted = offset + 4 + 20 - HEADER;
                covered[2] = (byte) (counted >>> 8);
                covered[3] = (byte) counted;
                try {
                    var mac = Mac.getInstance("HmacSHA1");
                    mac.init(new SecretKeySpec(password.getBytes(StandardCharsets.UTF_8), "HmacSHA1"));
                    mac.update(covered, 0, offset);
                    return Optional.of(mac.doFinal());
                } catch (GeneralSecurityException exception) {
                    throw new IllegalStateException("the JDK lacks HmacSHA1", exception);
                }
            }
            offset += 4 + (attributeLength + 3 & ~3);
        }
        return Optional.empty();
    }

    private static WireCheck.Rule rule(String id, String source, Function<List<WireDecode.Unit>, WireCheck.Verdict> check) {
        return new WireCheck.Rule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public String source() {
                return source;
            }

            @Override
            public WireCheck.Verdict check(List<WireDecode.Unit> units) {
                return check.apply(units);
            }
        };
    }
}

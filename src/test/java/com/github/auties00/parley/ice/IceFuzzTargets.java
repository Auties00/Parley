package com.github.auties00.parley.ice;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;

/// The fuzz target of the ICE candidate reader, which reads every remote candidate, trickled or in a description
/// (`tools/fuzz/README.md`).
class IceFuzzTargets {
    /// Parses one candidate, as UTF-8 text. The reader documents [IllegalArgumentException] for a malformed one,
    /// which is accepted only through its row of `fuzz-differences.tsv`. A candidate that parses must hold the
    /// component id range of RFC 8445 section 5.1.2.1 (1 to 256), a port of RFC 8839 section 5.1 and its transport.
    @FuzzTest
    void candidate(byte[] data) throws Exception {
        var run = Fuzz.start();
        var text = FuzzBytes.of(data).text();
        var parsed = run.documented("parse", "IceCandidate.parse:IllegalArgumentException",
                IllegalArgumentException.class, () -> IceCandidate.parse(text));
        if (parsed.isEmpty()) {
            return;
        }
        var candidate = parsed.get();
        run.require(candidate.component() >= 1 && candidate.component() <= 256, () -> "component "
                + candidate.component() + " (RFC 8445 section 5.1.2.1: 1 to 256)");
        run.require(candidate.port() >= 0 && candidate.port() <= 65535, () -> "port " + candidate.port());
        candidate.toString();
        run.output("IceCandidate");
    }


    /// {@return the seeds: candidates of the grammar of RFC 8839 section 5.1, host, server reflexive with its related
    /// address, and TCP with its type (RFC 6544 section 4.5)}
    static FuzzSeeds seeds() {
        return new FuzzSeeds()
                .add("candidate", "valid-IceCandidate-host.txt",
                        FuzzSeeds.utf8("candidate:1 1 UDP 2130706431 192.0.2.1 54321 typ host"))
                .add("candidate", "valid-IceCandidate-srflx.txt",
                        FuzzSeeds.utf8("candidate:2 1 UDP 1694498815 198.51.100.7 61665 typ srflx raddr 192.0.2.1 rport 54321"))
                .add("candidate", "valid-IceCandidate-tcp.txt",
                        FuzzSeeds.utf8("a=candidate:3 1 TCP 1518280447 192.0.2.1 9 typ host tcptype active generation 0"))
                .add("candidate", "seven-tokens.txt", FuzzSeeds.utf8("candidate:1 1 UDP 1 192.0.2.1 1 host"));
    }
}

/// The ICE and TURN sequence fuzzer's judges: a STUN and TURN codec written from the RFCs alone
/// ([com.github.auties00.parley.harness.trace.ice.StunWire]), a TURN server built on it whose lifetimes run on the
/// trace's clock ([com.github.auties00.parley.harness.trace.ice.TraceTurnServer]), the wire monitor that judges every
/// datagram two agents and their server exchange ([com.github.auties00.parley.harness.trace.ice.IceWireMonitor]),
/// and the account of what the rules judged over a campaign ([com.github.auties00.parley.harness.trace.ice.RuleTally]).
///
/// The subject that drives them is `subjects.IceSequenceSubject`. A rule's definition of right is an RFC section, the
/// Fetch Standard's bad port list or a contract `IceAgent` documents, named in the rule's source; the monitor reads
/// nothing with Parley's codec, so a codec that is wrong on both ends is still caught.
///
/// # What the monitor knows
///
/// The monitor sees a datagram when it is sent and again each time a copy is delivered, so what an agent knows is
/// what reached it: a check is valid, consent is fresh, and a permission or channel exists for the agent only once
/// the answer saying so arrived. A datagram an agent relays through its allocation is judged as the datagram it
/// carries, from the relayed address to the peer. Rules whose situation never arose judge nothing, and the campaign
/// fails a rule that judged nothing over all its runs, so a rule that can never fire does not pass for one that held.
package com.github.auties00.parley.harness.trace.ice;

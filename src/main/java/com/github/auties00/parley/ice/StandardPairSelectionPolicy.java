package com.github.auties00.parley.ice;

import java.util.List;
import java.util.Optional;

/// The policy of an agent without one: every nomination allowed, no pair preferred. The agent recognizes it by
/// identity and skips both calls, so an agent built without a policy runs exactly as before policies existed.
enum StandardPairSelectionPolicy implements PairSelectionPolicy {
    /// The only instance.
    INSTANCE;

    @Override
    public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
        return true;
    }

    @Override
    public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
        return Optional.empty();
    }
}

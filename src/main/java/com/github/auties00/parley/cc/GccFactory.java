package com.github.auties00.parley.cc;

/// The factory [CongestionControllerFactory#gcc()] returns, one instance so configurations that keep it compare
/// equal.
enum GccFactory implements CongestionControllerFactory {
    /// The only instance.
    INSTANCE;

    @Override
    public CongestionController create(CongestionConfig config) {
        return CongestionController.gcc(config);
    }
}

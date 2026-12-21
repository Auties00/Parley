package com.github.auties00.parley.cc;

/// The signal [CongestionSignal#none()] returns: every report is ignored, through the interface's defaults.
enum NoCongestionSignal implements CongestionSignal {
    /// The only instance.
    INSTANCE
}

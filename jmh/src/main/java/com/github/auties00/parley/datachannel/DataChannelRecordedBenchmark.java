package com.github.auties00.parley.datachannel;

import org.openjdk.jmh.annotations.Fork;

/// The round trips of [DataChannelBenchmark] while a flight recording with the JDK's default settings runs, as an
/// always-on production recording does: its times next to [DataChannelBenchmark]'s show what the recording costs
/// the data channel path, where an event recorded for every packet, with a stack trace, would add tens of percent.
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:StartFlightRecording:settings=default"})
public class DataChannelRecordedBenchmark extends DataChannelBenchmark {
}

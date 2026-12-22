"""Tests check-allocation.py, and that every benchmark the jar holds has an allocation baseline.

Usage: python3 check_allocation_test.py [benchmark list]

The optional benchmark list is the output of `java -jar jmh/target/benchmarks.jar -l`; with it, the suite also fails for
a benchmark without any baseline entry.
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("check_allocation", os.path.join(HERE, "check-allocation.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)
BENCHMARK_LIST = None


def result(benchmark, allocation, **params):
    return {"benchmark": benchmark, "params": {name: str(value) for name, value in params.items()} or None,
            "secondaryMetrics": {"gc.alloc.rate.norm": {"score": allocation}}}


class CheckAllocationTest(unittest.TestCase):
    def check(self, run, baseline):
        with tempfile.TemporaryDirectory() as directory:
            run_path = os.path.join(directory, "run.json")
            baseline_path = os.path.join(directory, "baseline.json")
            with open(run_path, "w", encoding="utf8") as file:
                json.dump(run, file)
            with open(baseline_path, "w", encoding="utf8") as file:
                json.dump(baseline, file)
            arguments = sys.argv
            sys.argv = ["check-allocation.py", run_path, baseline_path]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    CHECK.main()
            finally:
                sys.argv = arguments

    def test_within_baseline(self):
        self.check([result("a.B.c", 1000.0)], {"a.B.c": 1000.0})

    def test_regression_fails(self):
        with self.assertRaises(SystemExit) as failure:
            self.check([result("a.B.c", 1200.0)], {"a.B.c": 1000.0})
        self.assertIn("a.B.c", str(failure.exception.code))

    def test_missing_baseline_fails(self):
        with self.assertRaises(SystemExit) as failure:
            self.check([result("a.B.c", 1000.0), result("a.D.e", 10.0, size=1)], {"a.B.c": 1000.0})
        self.assertIn("a.D.e[size=1]", str(failure.exception.code))
        self.assertIn("no baseline", str(failure.exception.code))

    def test_unmeasured_baseline_passes(self):
        self.check([result("a.B.c", 1000.0)], {"a.B.c": 1000.0, "a.D.e": 5.0})

    def test_data_channel_tolerance(self):
        name = "com.github.auties00.parley.datachannel.DataChannelBenchmark.binary"
        self.check([result(name, 12000.0, size=1000)], {name + "[size=1000]": 10000.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 13000.0, size=1000)], {name + "[size=1000]": 10000.0})


    def test_strict_slack(self):
        name = "com.github.auties00.parley.rtp.session.ReceivePathBenchmark.receive"
        self.check([result(name, 190.0, fec="nack")], {name + "[fec=nack]": 172.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 228.0, fec="nack")], {name + "[fec=nack]": 172.0})

    def test_strict_feedback_without_escape_analysis(self):
        name = "com.github.auties00.parley.cc.GccBenchmark.feedbackWithoutEscapeAnalysis"
        self.check([result(name, 7341.8)], {name: 7341.8})
        with self.assertRaises(SystemExit):
            self.check([result(name, 7877.8)], {name: 7341.8})

    def test_strict_without_escape_analysis_send_paths(self):
        for name, baseline in (("com.github.auties00.parley.cc.GccBenchmark.packetSentWithoutEscapeAnalysis", 88.0),
                               ("com.github.auties00.parley.rtp.session.UlpfecSendBenchmark.send", 12336.5)):
            self.check([result(name, baseline + 24)], {name: baseline})
            with self.assertRaises(SystemExit):
                self.check([result(name, baseline + 48)], {name: baseline})

    def test_strict_relay_layers(self):
        # The layers above a datagram view, each way, without SCTP: one 48-byte slice per packet fails them
        for direction in ("receive", "send"):
            name = "com.github.auties00.parley.rtp.session.RelayLayersBenchmark." + direction + "WithoutEscapeAnalysis"
            self.check([result(name, 400.0, payloadSize=160)], {name + "[payloadSize=160]": 400.0})
            with self.assertRaises(SystemExit):
                self.check([result(name, 448.0, payloadSize=160)], {name + "[payloadSize=160]": 400.0})

    def test_strict_srtp_rekey(self):
        # Receiving around a rekey allocates what an unchanged stream does under AES-CM; one more object per packet
        # fails it, while the AES-GCM runs keep the default tolerance
        name = "com.github.auties00.parley.transport.SrtpRekeyBenchmark.protectUnprotect"
        params = dict(cipherSuite="AES_CM_128_HMAC_SHA1_80", keying="perSource", traffic="oldKeyInGrace")
        key = name + "[cipherSuite=AES_CM_128_HMAC_SHA1_80,keying=perSource,traffic=oldKeyInGrace]"
        self.check([result(name, 424.0, **params)], {key: 400.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 448.0, **params)], {key: 400.0})
        gcm = name + "[cipherSuite=AEAD_AES_128_GCM,keying=perSource,traffic=oldKeyInGrace]"
        self.check([result(name, 2100.0, **dict(params, cipherSuite="AEAD_AES_128_GCM"))], {gcm: 2000.0})

    def test_strict_srtp_unkeyed_source(self):
        # Receiving beside sources a rekey left unkeyed, or from one of them, allocates what an unchanged stream does
        # under AES-CM; one more object per packet fails it, while the AES-GCM runs keep the default tolerance
        name = "com.github.auties00.parley.transport.SrtpUnkeyedSourceBenchmark.protectUnprotect"
        for source in ("keyed", "unkeyed"):
            params = dict(cipherSuite="AES_CM_128_HMAC_SHA1_80", source=source)
            key = name + "[cipherSuite=AES_CM_128_HMAC_SHA1_80,source=" + source + "]"
            self.check([result(name, 424.0, **params)], {key: 400.0})
            with self.assertRaises(SystemExit):
                self.check([result(name, 448.0, **params)], {key: 400.0})
            gcm = name + "[cipherSuite=AEAD_AES_128_GCM,source=" + source + "]"
            self.check([result(name, 2100.0, **dict(params, cipherSuite="AEAD_AES_128_GCM"))], {gcm: 2000.0})

    def test_zero_slack(self):
        name = "com.github.auties00.parley.datachannel.SctpRtoBenchmark.observeAndUpdate"
        self.check([result(name, 0.0001)], {name: 0.0})
        with self.assertRaises(SystemExit):
            # The BigDecimal division of the delayed ack update left one Duration per operation
            self.check([result(name, 24.0)], {name: 0.0})

    def test_zero_slack_congestion_signal(self):
        # A report to a congestion signal allocates nothing; one record or boxed timestamp per report fails
        name = "com.github.auties00.parley.rtp.session.CustomCongestionControllerBenchmark.bufferLevel"
        self.check([result(name, 0.0001)], {name: 0.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 24.0)], {name: 0.0})
        other = "com.github.auties00.parley.rtp.session.CustomCongestionControllerBenchmark.sendReceive"
        self.check([result(other, 600.0)], {other: 576.2})

    def test_zero_slack_sframe(self):
        # The counter-mode suites and the custom SPIs allocate nothing per frame; the GCM suites keep what the JDK's
        # GCM engine allocates, which escape analysis varies from run to run, under the default tolerance
        name = "com.github.auties00.parley.sframe.SFrameBenchmark.roundTrip"
        self.check([result(name, 0.0001, suite="AES_128_CTR_HMAC_SHA256_32")],
                   {name + "[suite=AES_128_CTR_HMAC_SHA256_32]": 0.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 24.0, suite="AES_128_CTR_HMAC_SHA256_80")],
                       {name + "[suite=AES_128_CTR_HMAC_SHA256_80]": 0.0})
        self.check([result(name, 2120.0, suite="AES_128_GCM_SHA256_128")],
                   {name + "[suite=AES_128_GCM_SHA256_128]": 2000.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 2300.0, suite="AES_128_GCM_SHA256_128")],
                       {name + "[suite=AES_128_GCM_SHA256_128]": 2000.0})
        custom = "com.github.auties00.parley.sframe.SFrameCustomBenchmark.roundTrip"
        with self.assertRaises(SystemExit):
            self.check([result(custom, 24.0)], {custom: 0.0})

    def test_stale_baseline_fails(self):
        with self.assertRaises(SystemExit) as failure:
            self.check([result("a.B.c", 2168.0)], {"a.B.c": 4232.0})
        self.assertIn("a.B.c", str(failure.exception.code))
        self.assertIn("--write", str(failure.exception.code))

    def test_lower_within_noise_passes(self):
        self.check([result("a.B.c", 760.0)], {"a.B.c": 1000.0})
        self.check([result("a.B.c", 0.0)], {"a.B.c": 64.0})

    def test_loose_stale_fraction(self):
        name = "com.github.auties00.parley.it.LoopbackBenchmark.videoPackets"
        self.check([result(name, 50000.0)], {name: 84365.0})
        with self.assertRaises(SystemExit):
            self.check([result(name, 38624.0)], {name: 84365.0})

    def test_write_records_a_lower_figure(self):
        with tempfile.TemporaryDirectory() as directory:
            run_path = os.path.join(directory, "run.json")
            baseline_path = os.path.join(directory, "baseline.json")
            with open(run_path, "w", encoding="utf8") as file:
                json.dump([result("a.B.c", 2168.0)], file)
            with open(baseline_path, "w", encoding="utf8") as file:
                json.dump({"a.B.c": 4232.0}, file)
            arguments = sys.argv
            sys.argv = ["check-allocation.py", run_path, baseline_path, "--write"]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    CHECK.main()
            finally:
                sys.argv = arguments
            with open(baseline_path, encoding="utf8") as file:
                self.assertEqual({"a.B.c": 2168.0}, json.load(file))
        self.check([result("a.B.c", 2168.0)], {"a.B.c": 2168.0})


class BaselineCoverageTest(unittest.TestCase):
    def test_every_benchmark_has_a_baseline(self):
        if BENCHMARK_LIST is None:
            self.skipTest("no benchmark list given")
        with open(os.path.join(HERE, "allocation-baseline.json"), encoding="utf8") as file:
            recorded = {name.split("[")[0] for name in json.load(file)}
        with open(BENCHMARK_LIST, encoding="utf8") as file:
            benchmarks = [line.strip() for line in file if line.strip().startswith("com.")]
        self.assertTrue(benchmarks, "the list names no benchmark")
        self.assertEqual([], [name for name in benchmarks if name not in recorded])


if __name__ == "__main__":
    if len(sys.argv) > 1:
        BENCHMARK_LIST = sys.argv.pop(1)
    unittest.main()

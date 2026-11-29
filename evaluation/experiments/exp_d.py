"""Experiment D: sequential RTT without load (tab:rtt_metrics and tab:rtt_share).

Configurations: None (DEPs forwarding all frames, -f), NoOp, HMAC, Ed25519, RSA-2048, each with the two static policies
of the performance analysis (validity 2 h, i.e. no renewal during a run). Per configuration: 2 x 10000 discarded
exchanges, which warm up the DEPs, then 100000 measured exchanges. The clock, temperature, and throttling state of
all Raspberry Pi are sampled throughout.

Usage: python3 exp_d.py <output directory> [--dry]
"""
import json
import sys

from testbed import Testbed, static_policies, percentile

CONFIGURATIONS = ["None", "NoOp", "HMAC", "Ed25519", "RSA-2048"]


def run(tb, dry):
    warmup, readings = (1000, 2000) if dry else (10000, 100000)
    summary = []
    for name in CONFIGURATIONS:
        label = "d_" + name.replace("-", "")
        try:
            tb.crypto = name
            tb.start("D-%s" % name, static_policies("PT2H"), forward=(name == "None"))
            tb.cpu_sampler_start()
            per_exchange = 0.015 if name in ("Ed25519", "RSA-2048") else 0.002
            for index in range(2):
                tb.rtt("%s_warmup%d" % (label, index + 1), warmup, per_exchange=per_exchange)
            result = tb.rtt(label, readings, per_exchange=per_exchange)
            tb.cpu_sampler_stop(label)
            values = result["roundTripTimes"]
            row = dict(configuration=name, exchanges=len(values), lost=result["lost"], mean=result["mean"],
                       median=result["median"], deviation=result["standardDeviation"], min=result["min"],
                       max=result["max"], range=result["minMaxRange"], mid_range=result["minMaxMidrange"],
                       p99=percentile(values, 0.99), p999=percentile(values, 0.999),
                       le6=result["lowLatencyReadings"], le40=result["mediumLatencyReadings"],
                       le200=result["highLatencyReadings"], le1000=result["veryHighLatencyReadings"])
            summary.append(row)
            tb.log(json.dumps(row))
        except Exception as exception:
            tb.log("!!! configuration", name, "failed:", repr(exception))
            summary.append(dict(configuration=name, failed=repr(exception)))
    (tb.out / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    testbed = Testbed(sys.argv[1])
    try:
        run(testbed, "--dry" in sys.argv)
    except Exception as exception:
        testbed.log("!!! experiment D failed:", repr(exception))
    finally:
        testbed.shutdown()
        testbed.log("=== experiment D done")

"""Experiment C: throughput bounds, i.e. frame loss at SV rates and the highest sustained rate, with the RTT of a
concurrent exchange under load.

The active entity sends UDP datagrams of 150 B to the passive entity with iperf3 at a fixed rate for 60 s, while the
RTT benchmark measures a second flow (5000 exchanges, 10 ms apart, i.e. about 100 exchanges/s). Ladder: 600, 1200,
1800, 2400, 3000, 4000, 4800 frames/s, then steps of 1000 until a run loses more than 0.1 % or does not reach its rate,
then steps of 200 from the last sustained rate. Afterwards five runs each at 4000, 4800, and the highest sustained
rate; the maximum is the highest rate at which all five runs lose at most 0.1 %, found by stepping down by 200 if one
of them fails. Variants: static policies (validity 2 h), dynamic policies (V = 5 s), and the DEPs forwarding all
frames as a baseline. A discarded run of 60 s at 4000 frames/s precedes each ladder.

Usage: python3 exp_c.py <output directory> [--dry] [--variants static,dynamic,forwarding]
"""
import json
import sys

from testbed import Testbed, static_policies, dynamic_policies, attributes, percentile, ACTIVE

THRESHOLD = 0.001
BASE_RATES = (600, 1200, 1800, 2400, 3000, 4000, 4800)
CAP = 40000


def step(tb, variant, rate, seconds, tag):
    label = "c_%s_%d_%s" % (variant, rate, tag)
    # A probe that outlived its run, e.g. waiting for lost replies, must not block the port of the next one
    tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    probe = tb.rtt_background(label + "_rtt", int(5000 * seconds / 60), 0.01)
    lost, packets = tb.iperf(label, rate, seconds)
    try:
        probe.wait(timeout=120)
    except Exception:
        probe.kill()
        tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    rtt = tb.fetch_rtt(label + "_rtt")
    values = rtt["roundTripTimes"] if rtt else []
    ok = packets is not None and packets >= 0.98 * rate * seconds and lost <= THRESHOLD * packets
    row = dict(variant=variant, rate=rate, run=tag, lost=lost, packets=packets,
               loss_percent=None if not packets else round(100.0 * lost / packets, 4), sustained=ok,
               rtt_exchanges=len(values), rtt_lost=rtt["lost"] if rtt else None, rtt_median=percentile(values, 0.5),
               rtt_p99=percentile(values, 0.99), rtt_max=max(values) if values else None,
               rtt_le6=sum(1 for v in values if v <= 6))
    tb.log(json.dumps(row))
    return row


def ladder(tb, variant, dry):
    seconds = 10 if dry else 60
    rows = []
    tb.log("warm-up:", step(tb, variant, 4000, seconds, "warmup")["lost"])
    for rate in ((600, 4800) if dry else BASE_RATES):
        rows.append(step(tb, variant, rate, seconds, "ladder"))
    good, rate = 4800, 5800
    while rate <= CAP:
        row = step(tb, variant, rate, seconds, "ladder")
        rows.append(row)
        if not row["sustained"] or dry:
            break
        good, rate = rate, rate + 1000
    failed = rate
    rate = good + 200
    while not dry and rate < failed:
        row = step(tb, variant, rate, seconds, "ladder")
        rows.append(row)
        if not row["sustained"]:
            break
        good, rate = rate, rate + 200
    # Repetitions at the SV rates and at the highest sustained rate
    repetitions = 1 if dry else 5
    for rate in (4000, 4800):
        rows += [step(tb, variant, rate, seconds, "rep%d" % index) for index in range(repetitions)]
    maximum = None
    for attempt in range(1 if dry else 6):
        candidate = good - 200 * attempt
        runs = [step(tb, variant, candidate, seconds, "max%d" % index) for index in range(repetitions)]
        rows += runs
        if all(run["sustained"] for run in runs):
            maximum = candidate
            break
    tb.log("=== %s: highest rate sustained by all %d runs: %s frames/s" % (variant, repetitions, maximum))
    return dict(variant=variant, ladder_maximum=good, maximum=maximum, runs=rows)


def run(tb, dry, variants):
    summary = []
    for variant in variants:
        try:
            if variant == "static":
                tb.start("C-static", static_policies("PT2H"))
            elif variant == "dynamic":
                tb.start("C-dynamic", dynamic_policies(), attributes("PT5S", "PT1S"))
            else:
                tb.start("C-forwarding", None, forward=True)
            summary.append(ladder(tb, variant, dry))
        except Exception as exception:
            tb.log("!!! variant", variant, "failed:", repr(exception))
            summary.append(dict(variant=variant, failed=repr(exception)))
        (tb.out / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    selected = ["static", "dynamic", "forwarding"]
    for argument in sys.argv:
        if argument.startswith("--variants="):
            selected = argument.split("=", 1)[1].split(",")
    testbed = Testbed(sys.argv[1], crypto="HMAC")
    try:
        run(testbed, "--dry" in sys.argv, selected)
    except Exception as exception:
        testbed.log("!!! experiment C failed:", repr(exception))
    finally:
        testbed.shutdown()
        testbed.log("=== experiment C done")

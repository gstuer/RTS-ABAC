"""Experiment C: throughput bounds, i.e. the highest sustained rate, with the RTT of a concurrent exchange under load.

The active entity sends UDP datagrams of 150 B to the passive entity with iperf3 at a fixed rate, while the RTT
benchmark measures a second flow (exchanges 10 ms apart, i.e. about 100 exchanges/s). A run is sustained if it loses at
most 0.1 % and reaches 98 % of its rate. A discarded warm-up ramp of 60 s each at 2000, 4000, 6000, and 8000 frames/s,
i.e. below the maximum of every variant, precedes each ladder. A single warm-up run of 60 s at 4000 frames/s was not
enough for the published DEP: it then lost 2.1 % and 1.1 % at 10000 frames/s, but sustained 9800 frames/s in all runs
shortly afterwards (and 12800 frames/s in the published campaign, whose ladder rose gradually from 600 frames/s).

Ladder. The search runs last 30 s: steps of 10000 frames/s from 10000 until a run is not sustained, then bisection
between the last sustained and the first failed rate, rounded to 200, until they are 200 apart. A search run that is
not sustained is repeated once, and the rate counts as failed only if the repetition fails as well, so that a single
random loss does not end the search. The maximum is then confirmed as before: five runs of 60 s at the highest rate
the search passed; if one of them is not sustained, the rate is lowered by 200 and five runs start again. The maximum
is the highest rate at which all five runs are sustained.

Pause after a failed run. An overloaded run can leave state that affects the next run: a DEP with a cached thread
pool starts a thread per message while all of its threads are busy, and these threads stay idle for 60 s afterwards,
which lengthens the garbage collections. Therefore, every run that is not sustained is followed by a pause of
FAILURE_PAUSE seconds in all variants, before and after which the thread counts of the JVMs are logged.

Variants: static policies (validity 2 h) with HMAC, static policies with NoOp authentication (static-noop), dynamic
policies (V = 5 s) with HMAC, and the DEPs forwarding all frames as a baseline.

The UDP payload of the load is 150 B unless --length gives another one, e.g. 1472 B, the largest payload whose frame
fits the MTU of 1500 B.

Bandwidth test. After the ladder, iperf3 runs once more for BANDWIDTH_SECONDS without a rate limit (-b 0), i.e. the
active entity sends as fast as it can, and the received throughput is what the DEPs deliver under overload. No RTT
benchmark runs concurrently. --bandwidth-only runs the warm-up ramp and the bandwidth test without the ladder.

Usage: python3 exp_c.py <output directory> [--dry] [--variants=static,static-noop,dynamic,forwarding]
       [--length=<bytes>] [--bandwidth-only]
"""
import json
import sys
import time

from testbed import Testbed, static_policies, dynamic_policies, attributes, percentile, ACTIVE, DEP1, DEP2, HUCK

THRESHOLD = 0.001
COARSE_STEP, RESOLUTION, CAP = 10000, 200, 150000
SEARCH_SECONDS, MAXIMUM_SECONDS, WARMUP_RATES = 30, 60, (2000, 4000, 6000, 8000)
# Near the maximum, the loss of a run varies, so that the confirmation may have to step down several times
REPETITIONS, MAX_STEP_DOWNS = 5, 15
# Longer than the 60 s after which idle threads of a cached thread pool end
FAILURE_PAUSE = 70
# UDP payload of the load in bytes (--length)
LENGTH = 150
BANDWIDTH_SECONDS = 30


def step(tb, variant, rate, seconds, tag):
    label = "c_%s_%d_%s" % (variant, rate, tag)
    # A probe that outlived its run, e.g. waiting for lost replies, must not block the port of the next one
    tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    probe = tb.rtt_background(label + "_rtt", int(5000 * seconds / 60), 0.01)
    lost, packets = tb.iperf(label, rate, seconds, LENGTH)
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


def thread_counts(tb):
    """Number of threads of each JVM on the hosts of the DEPs and of huckleberry, e.g. "pep:31"."""
    command = "ps -C java -o nlwp=,args= | sed -E 's/^ *([0-9]+) .*-jar ([a-z]+)\\.jar.*/\\2:\\1/' | tr '\\n' ' '"
    return {host: tb.pi(host, command) for host in (DEP1, DEP2, HUCK)}


def pause_after_failure(tb):
    tb.log("pause after a failed run, threads before:", thread_counts(tb))
    time.sleep(FAILURE_PAUSE)
    tb.log("pause done, threads after:", thread_counts(tb))


def warm_up(tb, variant, dry):
    for rate in WARMUP_RATES[1:2] if dry else WARMUP_RATES:
        tb.log("warm-up at %d frames/s:" % rate, step(tb, variant, rate, 10 if dry else 60, "warmup")["lost"])


def bandwidth(tb, variant, dry):
    """iperf3 without a rate limit (-b 0): sent and received throughput of the UDP payload."""
    label = "c_%s_bandwidth" % variant
    tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    lost, packets = tb.iperf(label, 0, 10 if dry else BANDWIDTH_SECONDS, LENGTH)
    row = dict(variant=variant, run="bandwidth", length=LENGTH, lost=lost, packets=packets)
    try:
        end = json.loads((tb.out / "iperf" / (label + ".json")).read_text())["end"]
        sent, received = end["sum_sent"], end["sum_received"]
        row.update(sent_mbps=round(sent["bits_per_second"] / 1e6, 1),
                   received_mbps=round(received["bits_per_second"] / 1e6, 1),
                   sent_pps=round(sent["packets"] / sent["seconds"]),
                   received_pps=round((received["packets"] - received["lost_packets"]) / received["seconds"]),
                   loss_percent=round(received["lost_percent"], 4))
    except (OSError, ValueError, KeyError) as exception:
        row.update(error=repr(exception))
    tb.log("bandwidth test:", json.dumps(row))
    tb.log("threads after the bandwidth test:", thread_counts(tb))
    return row


def ladder(tb, variant, dry):
    search, seconds = (10, 10) if dry else (SEARCH_SECONDS, MAXIMUM_SECONDS)
    repetitions, cap = (1, 20000) if dry else (REPETITIONS, CAP)
    rows = []
    warm_up(tb, variant, dry)

    def run_at(rate, tag, duration):
        row = step(tb, variant, rate, duration, tag)
        rows.append(row)
        if not row["sustained"] and not dry:
            pause_after_failure(tb)
        return row["sustained"]

    def passes(rate):
        # A search run that is not sustained is repeated once, as a single run can lose frames by chance
        return run_at(rate, "search", search) or run_at(rate, "retry", search)

    good, rate = 0, COARSE_STEP
    while rate <= cap and passes(rate):
        good, rate = rate, rate + COARSE_STEP
    failed = rate
    while failed - good > RESOLUTION:
        middle = min(max(round((good + failed) / 2 / RESOLUTION) * RESOLUTION, good + RESOLUTION),
                     failed - RESOLUTION)
        if passes(middle):
            good = middle
        else:
            failed = middle

    # Confirmation of the maximum: all runs at a rate have to be sustained, otherwise the rate is lowered
    maximum = None
    for attempt in range(1 if dry else MAX_STEP_DOWNS + 1):
        candidate = good - RESOLUTION * attempt
        if candidate <= 0:
            break
        if all(run_at(candidate, "max%d" % index, seconds) for index in range(repetitions)):
            maximum = candidate
            break
    tb.log("=== %s: highest rate sustained by all %d runs: %s frames/s" % (variant, repetitions, maximum))
    return dict(variant=variant, ladder_maximum=good, maximum=maximum, runs=rows)


def run(tb, dry, variants, bandwidth_only=False):
    summary = []
    for variant in variants:
        try:
            tb.crypto = "NoOp" if variant == "static-noop" else "HMAC"
            if variant in ("static", "static-noop"):
                tb.start("C-%s" % variant, static_policies("PT2H"))
            elif variant == "dynamic":
                tb.start("C-dynamic", dynamic_policies(), attributes("PT5S", "PT1S"))
            else:
                tb.start("C-forwarding", None, forward=True)
            if bandwidth_only:
                warm_up(tb, variant, dry)
                summary.append(dict(variant=variant))
            else:
                summary.append(ladder(tb, variant, dry))
            summary[-1]["bandwidth"] = bandwidth(tb, variant, dry)
        except Exception as exception:
            tb.log("!!! variant", variant, "failed:", repr(exception))
            summary.append(dict(variant=variant, failed=repr(exception)))
        (tb.out / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    selected = ["static", "static-noop", "dynamic", "forwarding"]
    for argument in sys.argv:
        if argument.startswith("--variants="):
            selected = argument.split("=", 1)[1].split(",")
        if argument.startswith("--length="):
            LENGTH = int(argument.split("=", 1)[1])
    testbed = Testbed(sys.argv[1], crypto="HMAC")
    try:
        run(testbed, "--dry" in sys.argv, selected, "--bandwidth-only" in sys.argv)
    except Exception as exception:
        testbed.log("!!! experiment C failed:", repr(exception))
    finally:
        testbed.shutdown()
        testbed.log("=== experiment C done")

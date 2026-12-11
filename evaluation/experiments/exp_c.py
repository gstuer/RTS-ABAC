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
benchmark runs concurrently. --bandwidth-only runs the warm-up ramp, the calibration, and the bandwidth test without
the ladder.

Calibration. After the warm-up ramp, the active entity sends CALIBRATION_RATE frames/s for CALIBRATION_SECONDS without
the RTT benchmark. DEP 1 records the lengths of CALIBRATION_FRAMES whole frames it sends to DEP 2 (or, forwarding, to
the passive entity), which give the bytes and IP packets per frame on the link between the DEPs, i.e. the overhead of
the encapsulation, and thereby the frame rate that fills this link. The byte counters of the interfaces are not used,
as they count the same frames differently: DEP 2 (eth0, received) leaves out the Ethernet header, and DEP 1 (eth0,
sent) counts a few bytes more than the frame.

Counters. During each iperf3 run, a helper on core 0 of both DEPs, i.e. off the measured cores (counters.py), reads
the CPU times, the UDP counters, and the interface counters only on request: before the run, at the start and at the
end of its steady part, and after it (counters/<label>-<host>.txt). The steady part begins COUNTER_MARGIN seconds
after DEP 1 received the first datagram of the load and ends COUNTER_MARGIN seconds before the load ends (a quarter
of the run each in shorter runs). The CPU load and the packet rates are taken over the steady part, and the drops at
the UDP receive buffer over the whole run. Sampling every second instead appeared to lower the throughput of
forwarding DEPs under overload.

Usage: python3 exp_c.py <output directory> [--dry] [--variants=static,static-noop,dynamic,forwarding]
       [--length=<bytes>] [--bandwidth-only]
"""
import json
import subprocess
import sys
import threading
import time

from testbed import (Testbed, static_policies, dynamic_policies, attributes, percentile, ACTIVE, PASSIVE, DEP1, DEP2,
                     HUCK, NET, SSH)

THRESHOLD = 0.001
COARSE_STEP, RESOLUTION, CAP = 10000, 200, 150000
SEARCH_SECONDS, MAXIMUM_SECONDS, WARMUP_RATES = 30, 60, (2000, 4000, 6000, 8000)
# Near the maximum, the loss of a run varies, so that the confirmation may have to step down several times
REPETITIONS, MAX_STEP_DOWNS = 5, 15
# Longer than the 60 s after which idle threads of a cached thread pool end
FAILURE_PAUSE = 70
# UDP payload of the load in bytes (--length), and the Ethernet (14 B), IPv4 (20 B), and UDP (8 B) headers of its frames
LENGTH, HEADERS = 150, 42
BANDWIDTH_SECONDS = 30
# Below the maximum of every variant and length
CALIBRATION_RATE, CALIBRATION_SECONDS = 5000, 20
COUNTER_MARGIN, CALIBRATION_FRAMES = 5, 1000
# Links of the testbed, and the bytes per packet on the wire beyond the frame: frame check sequence (4 B), preamble and
# start frame delimiter (8 B), and inter-frame gap (12 B)
LINK_BITS_PER_SECOND, WIRE_OVERHEAD = 1e9, 24
HOST_NAMES = {DEP1: "dep1", DEP2: "dep2"}
HELPER = "sudo taskset -c 0 python3 -u counters.py"


def wait_until(condition, timeout):
    end = time.time() + timeout
    while not condition() and time.time() < end:
        time.sleep(0.1)
    return condition()


def counters_start(tb, label):
    """Starts the helper on both DEPs, of which DEP 1 waits for the load, and returns once both took their snapshot
    before the run."""
    directory = tb.out / "counters"
    directory.mkdir(exist_ok=True)
    helpers = {}
    for host in (DEP1, DEP2):
        path = directory / ("%s-%s.txt" % (label, HOST_NAMES[host]))
        with open(path, "w") as file:
            process = subprocess.Popen(SSH + ["pi@" + NET + host, HELPER + (" --load eth1" if host == DEP1 else "")],
                                       stdin=subprocess.PIPE, stdout=file, stderr=subprocess.DEVNULL, text=True)
        helpers[host] = (process, path)
    wait_until(lambda: all(" pre" in path.read_text() for _, path in helpers.values()), 60)
    return helpers


def request(helpers, line):
    for process, _ in helpers.values():
        try:
            process.stdin.write(line + "\n")
            process.stdin.flush()
        except OSError:
            pass


def counters_stop(helpers):
    """Takes the snapshot after the run, ends the helpers, and returns the summary of each DEP by its name, e.g.
    "dep1", and the frame lengths if DEP 1 recorded them."""
    request(helpers, "post")
    result = {}
    for host, (process, path) in helpers.items():
        try:
            process.stdin.close()
            process.wait(timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
        text = path.read_text()
        result[HOST_NAMES[host]] = summarize(parse_counters(text))
        for line in text.splitlines():
            if line.startswith("LENGTHS "):
                result["lengths"] = dict(zip(("frames", "packets", "bytes"), map(int, line.split()[1:4])))
    return result


def parse_counters(text):
    """The snapshots of a helper, each with its time and tag."""
    samples, names = [], None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[0] == "T":
            samples.append({"t": float(parts[1]), "tag": parts[2] if len(parts) > 2 else None})
        elif not samples:
            continue
        elif parts[0].startswith("cpu") and len(parts) >= 9:
            # user, nice, system, idle, iowait, irq, softirq, steal; the guest times are included in user and nice
            values = [int(value) for value in parts[1:9]]
            samples[-1][parts[0]] = (sum(values) - values[3] - values[4], sum(values))
        elif parts[0] == "Udp:" and not parts[1].isdigit():
            names = parts[1:]
        elif parts[0] == "Udp:" and names and len(parts) == len(names) + 1:
            samples[-1]["udp"] = dict(zip(names, (int(value) for value in parts[1:])))
        elif parts[0].startswith("eth") and ":" in line and len(line.split(":", 1)[1].split()) == 16:
            name, rest = line.split(":", 1)
            values = [int(value) for value in rest.split()]
            samples[-1][name.strip()] = dict(rx_packets=values[1], tx_packets=values[9])
    return [sample for sample in samples if "udp" in sample and "eth0" in sample]


def summarize(samples):
    """CPU load per core in %, received UDP datagrams/s, and packets/s per interface over the steady part of a run, and
    the drops at the UDP receive buffer over the whole run."""
    tagged = {sample["tag"]: sample for sample in samples}
    result = {}
    if "pre" in tagged and "post" in tagged:
        result["udp_rcvbuf_errors"] = tagged["post"]["udp"]["RcvbufErrors"] - tagged["pre"]["udp"]["RcvbufErrors"]
    if "start" not in tagged or "end" not in tagged:
        result["error"] = "no snapshots of the steady part, as DEP 1 did not detect the load"
        return result
    a, b = tagged["start"], tagged["end"]
    seconds = b["t"] - a["t"]
    cores = sorted(key for key in a if key.startswith("cpu") and key != "cpu")
    result.update(seconds=round(seconds, 1),
                  cpu_busy_percent=[round(100.0 * (b[core][0] - a[core][0]) / max(1, b[core][1] - a[core][1]), 1)
                                    for core in cores],
                  udp_received_per_s=round((b["udp"]["InDatagrams"] - a["udp"]["InDatagrams"]) / seconds))
    for name in ("eth0", "eth1"):
        if name in a and name in b:
            result[name] = dict(rx_pps=round((b[name]["rx_packets"] - a[name]["rx_packets"]) / seconds),
                                tx_pps=round((b[name]["tx_packets"] - a[name]["tx_packets"]) / seconds))
    return result


def measured_iperf(tb, label, rate, seconds, lengths_to=None):
    """iperf3 run with the counters of both DEPs; returns (lost, packets, summaries). With lengths_to, DEP 1 also
    records the lengths of CALIBRATION_FRAMES whole frames it sends to these addresses in the steady part."""
    helpers = counters_start(tb, label)
    result = {}

    def load():
        try:
            result["iperf"] = tb.iperf(label, rate, seconds, LENGTH)
        except Exception as exception:
            result["exception"] = exception

    thread = threading.Thread(target=load)
    thread.start()
    detection = helpers[DEP1][1]
    if wait_until(lambda: "LOAD " in detection.read_text() or not thread.is_alive(), seconds + 600) \
            and "LOAD " in detection.read_text():
        begin, margin = time.time(), min(COUNTER_MARGIN, seconds / 4)
        time.sleep(max(0.0, begin + margin - time.time()))
        request(helpers, "start")
        if lengths_to:
            request({DEP1: helpers[DEP1]}, "lengths %d eth0 %s" % (CALIBRATION_FRAMES, ",".join(lengths_to)))
        time.sleep(max(0.0, begin + seconds - margin - time.time()))
        request(helpers, "end")
    thread.join()
    summaries = counters_stop(helpers)
    if "exception" in result:
        raise result["exception"]
    lost, packets = result.get("iperf", (None, None))
    return lost, packets, summaries


def step(tb, variant, rate, seconds, tag):
    label = "c_%s_%d_%s" % (variant, rate, tag)
    # A probe that outlived its run, e.g. waiting for lost replies, must not block the port of the next one
    tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    probe = tb.rtt_background(label + "_rtt", int(5000 * seconds / 60), 0.01)
    lost, packets, hosts = measured_iperf(tb, label, rate, seconds)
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
               rtt_le6=sum(1 for v in values if v <= 6), **hosts)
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


def calibration(tb, variant, dry):
    """Bytes and IP packets per frame on the link from DEP 1 to DEP 2, and the frame rate that fills this link."""
    label = "c_%s_calibration" % variant
    tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    # Encapsulated, the frames go to DEP 2, and forwarded, to the passive entity
    lost, packets, hosts = measured_iperf(tb, label, CALIBRATION_RATE, 10 if dry else CALIBRATION_SECONDS,
                                          (NET + DEP2, NET + PASSIVE))
    row = dict(variant=variant, run="calibration", rate=CALIBRATION_RATE, length=LENGTH, frame_bytes=LENGTH + HEADERS,
               lost=lost, packets=packets)
    lengths = hosts.pop("lengths", None)
    if lengths and lengths["frames"]:
        bytes_per_frame = lengths["bytes"] / lengths["frames"]
        packets_per_frame = lengths["packets"] / lengths["frames"]
        wire_bytes = bytes_per_frame + packets_per_frame * WIRE_OVERHEAD
        row.update(recorded_frames=lengths["frames"], dep_link_bytes_per_frame=round(bytes_per_frame, 1),
                   dep_link_packets_per_frame=round(packets_per_frame, 3),
                   dep_link_limit=round(LINK_BITS_PER_SECOND / 8 / wire_bytes))
    else:
        row["error"] = "DEP 1 recorded no frame lengths"
    row.update(hosts)
    tb.log("calibration:", json.dumps(row))
    return row


def bandwidth(tb, variant, dry, calibration_row):
    """iperf3 without a rate limit (-b 0): sent and received throughput of the UDP payload, and the share of the link
    from DEP 1 to DEP 2 that the frames sent by DEP 1 occupy according to the calibration."""
    label = "c_%s_bandwidth" % variant
    tb.pi(ACTIVE, "sudo pkill -f '[A]ctiveEntity'; true")
    lost, packets, hosts = measured_iperf(tb, label, 0, 10 if dry else BANDWIDTH_SECONDS)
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
    try:
        frames = hosts["dep1"]["eth0"]["tx_pps"] / calibration_row["dep_link_packets_per_frame"]
        row["dep_link_utilization"] = round(frames / calibration_row["dep_link_limit"], 4)
    except (KeyError, TypeError, ZeroDivisionError):
        pass
    row.update(hosts)
    tb.log("bandwidth test:", json.dumps(row))
    tb.log("threads after the bandwidth test:", thread_counts(tb))
    return row


def throughput(maximum, calibration_row):
    """The maximum as Mbit/s of the UDP payload and of the frames, and the share of the link from DEP 1 to DEP 2 that
    it occupies according to the calibration."""
    if not maximum:
        return {}
    result = dict(maximum_payload_mbps=round(maximum * LENGTH * 8 / 1e6, 1),
                  maximum_frame_mbps=round(maximum * (LENGTH + HEADERS) * 8 / 1e6, 1))
    if calibration_row.get("dep_link_limit"):
        result["dep_link_utilization"] = round(maximum / calibration_row["dep_link_limit"], 3)
    return result


def ladder(tb, variant, dry):
    """Returns the highest rate the search passed, the confirmed maximum, and all runs."""
    search, seconds = (10, 10) if dry else (SEARCH_SECONDS, MAXIMUM_SECONDS)
    repetitions, cap = (1, 20000) if dry else (REPETITIONS, CAP)
    rows = []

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
    return good, maximum, rows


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
            warm_up(tb, variant, dry)
            calibration_row = calibration(tb, variant, dry)
            summary.append(dict(variant=variant, length=LENGTH, calibration=calibration_row))
            if not bandwidth_only:
                good, maximum, rows = ladder(tb, variant, dry)
                summary[-1].update(ladder_maximum=good, maximum=maximum, **throughput(maximum, calibration_row),
                                   runs=rows)
            summary[-1]["bandwidth"] = bandwidth(tb, variant, dry, calibration_row)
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

"""Experiment B: enforcement overhead with several decisions per flow (conflict resolution) and with the decisions of
many flows cached at each DEP, and the service time of a PDP with many policies.

Config 1: k decisions match the measured flow, k in {1, 2, 5, 10}, as nested grants of increasingly specific flow
patterns and conflicting grants of an equal flow pattern, all resolving to a grant for the same next hop. Each k uses a
measured flow of its own (UDP port 8100 + k), so that its session initialization states the current policy set.
Config 2: one policy per flow for n flows, n in {1, 5, 10, 50, 100, 250, 500, 1000, 5000, 10000}: the measured flow
(UDP port 8000) and n - 1 further flows (UDP destination ports from 20000), whose decisions the flow generator installs
at both DEPs (two passes at 200 flows/s). The policies are added through the policy document of the PASP, without a
restart. NoOp authentication, as in the original enforcement overhead table. The PDP is warmed up with 10000
access requests of flows that no policy matches, the DEPs with 2 x 10000 exchanges; then 100000 exchanges per
configuration. The PDP service times of the generated flows are taken at its network interface.

Usage: python3 exp_b.py <output directory> [--dry]
"""
import json
import sys
import time

from testbed import Testbed, ethernet, grant, percentile, LINGON, GOOSE, NET, DEP1, DEP2, PDP, ACTIVE, PASSIVE

FORWARD, REVERSE = NET + DEP2, NET + DEP1
FIRST_FLOW_PORT = 20000


def matching_policies(port, k):
    """k policies per direction whose flow patterns match the flow of the given UDP port, and no other flow: nested
    patterns of increasing specificity, then conflicting grants of the most specific one."""
    def patterns(source_mac, destination_mac, source_ip):
        nested = [ethernet(source_mac, destination_mac, {"type": "udp", "destinationPort": port}),
                  ethernet(source_mac, destination_mac, {"type": "ipv4", "protocol": "udp",
                                                         "enclosed": {"type": "udp", "destinationPort": port}}),
                  ethernet(source_mac, destination_mac, {"type": "ipv4", "source": source_ip, "protocol": "udp",
                                                         "enclosed": {"type": "udp", "destinationPort": port}}),
                  ethernet(source_mac, destination_mac, {"type": "ipv4", "source": source_ip, "protocol": "udp",
                                                         "enclosed": {"type": "udp", "sourcePort": port, "destinationPort": port}})]
        return [nested[min(index, len(nested) - 1)] for index in range(k)]
    policies = []
    for direction, (source_mac, destination_mac, source_ip, nexthop) in (
            ("f", (LINGON, GOOSE, NET + ACTIVE, FORWARD)), ("r", (GOOSE, LINGON, NET + PASSIVE, REVERSE))):
        for index, flow in enumerate(patterns(source_mac, destination_mac, source_ip)):
            policies.append(grant("k%d-%s%d-%d" % (k, direction, index, port), flow, nexthop, "PT2H"))
    return policies


def flow_policies(count):
    """The measured flow of port 8000 in both directions and count further flows of one policy each."""
    policies = [grant("probe-f", ethernet(LINGON, GOOSE, {"type": "ipv4", "enclosed": {"type": "udp", "destinationPort": 8000}}), FORWARD, "PT2H"),
                grant("probe-r", ethernet(GOOSE, LINGON, {"type": "ipv4", "enclosed": {"type": "udp", "destinationPort": 8000}}), REVERSE, "PT2H")]
    policies += [grant("flow-%d" % index, ethernet(LINGON, GOOSE, {"type": "ipv4", "enclosed": {"type": "udp", "destinationPort": FIRST_FLOW_PORT + index}}),
                       FORWARD, "PT2H") for index in range(count)]
    return policies


def document(policies):
    return {"pdps": [PDP], "policies": policies}


def measure(tb, label, readings, port, **extra):
    result = tb.rtt(label, readings, port=port)
    values = result["roundTripTimes"]
    row = dict(label=label, exchanges=len(values), lost=result["lost"], mean=result["mean"], median=result["median"],
               p99=percentile(values, 0.99), max=result["max"], le6=result["lowLatencyReadings"], **extra)
    tb.log(json.dumps(row))
    return row


def run(tb, dry):
    readings, warmup = (5000, 2000) if dry else (100000, 10000)
    ks = (1, 2, 5, 10)
    ns = (1, 5, 10, 50, 100) if dry else (1, 5, 10, 50, 100, 250, 500, 1000, 5000, 10000)
    summary = {"k": [], "n": []}
    # Idle flows are no longer renewed after 60 s, so that the warm-up flows below disappear from the DEPs; the measured
    # flows do not need a renewal, as their decisions are valid for 2 h.
    tb.start("B", document(flow_policies(0) + matching_policies(8101, 1)), verifier=False, dep_arguments="--idle-timeout 60")
    # The PDP is warmed up with access requests of flows that no policy matches, which it answers with the default
    # denial; these flows are no longer renewed after 60 s, and their decisions expire 60 s later.
    tb.log("PDP warm-up:", tb.flows(40000, 500 if dry else 10000, 200))
    time.sleep(130)

    # Config 1: k matching decisions
    for k in ks:
        port = 8100 + k
        try:
            current = flow_policies(0) + [p for j in ks if j <= k for p in matching_policies(8100 + j, j)]
            tb.set_policies(document(current), "B-k%d" % k)
            time.sleep(5)
            tb.start_passive(port)
            if k == ks[0]:
                for index in range(2):
                    tb.rtt("b_warmup%d" % (index + 1), warmup, port=port)
            summary["k"].append(measure(tb, "b_k%d" % k, readings, port, k=k))
        except Exception as exception:
            tb.log("!!! configuration k =", k, "failed:", repr(exception))
            summary["k"].append(dict(k=k, failed=repr(exception)))

    # Config 2: n flows with one policy each
    tb.start_passive(8000)
    installed = 0
    for n in ns:
        try:
            further = n - 1
            tb.set_policies(document(flow_policies(further) + [p for j in ks for p in matching_policies(8100 + j, j)]), "B-n%d" % n)
            time.sleep(5 + further / 1000)
            pdp_times = []
            if further > installed:
                label = "b_flows_n%d" % n
                tb.sniff_start(label, int((further - installed) * 2 / 200) + 300)
                tb.log("flows %d-%d:" % (installed, further - 1), tb.flows(FIRST_FLOW_PORT + installed, further - installed, 200, 2))
                pdp_times, _ = tb.service_times(tb.sniff_stop(label))
                installed = further
            time.sleep(3)
            cached = [tb.pi(h, "grep 'Session initialization of' pep.log | tail -1 | cut -c17-140") for h in (DEP1, DEP2)]
            summary["n"].append(measure(tb, "b_n%d" % n, readings, 8000, n=n, pdp_service_median_us=percentile(pdp_times, 0.5),
                                        pdp_service_p99_us=percentile(pdp_times, 0.99), pdp_requests=len(pdp_times), caches=cached))
        except Exception as exception:
            tb.log("!!! configuration n =", n, "failed:", repr(exception))
            summary["n"].append(dict(n=n, failed=repr(exception)))
    (tb.out / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    testbed = Testbed(sys.argv[1], crypto="NoOp")
    try:
        run(testbed, "--dry" in sys.argv)
    except Exception as exception:
        testbed.log("!!! experiment B failed:", repr(exception))
    finally:
        testbed.shutdown()
        testbed.log("=== experiment B done")

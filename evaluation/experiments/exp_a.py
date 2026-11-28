"""Experiment A: session initialization overhead, i.e. the additional RTT of the first exchange of a flow, which
comprises one access request and session initialization per direction, and the service times of the PDPs.

Every measured exchange is the first of the flows of both directions: the DEPs cease renewing a flow after 1 s
without frames (--idle-timeout 1), all decisions are valid for 1 s, and the RTT benchmark pauses 3 s between two
exchanges. Configurations: {static, dynamic} x {no verification, sender, receiver, both}. The DEPs are restarted per
verification setting, as their key material is cached by their peers; the policies change between static and dynamic
through the policy document of the PASP, without a restart. The PDP is warmed up with access requests of generated
flows after each start. The service times are taken at the network interface of huckleberry.

Usage: python3 exp_a.py <output directory> [--dry]
"""
import json
import sys
import time

from testbed import Testbed, static_policies, dynamic_policies, attributes, percentile, DEP1, DEP2

VERIFICATION = {"none": "", "sender": "--decision-verification none 192.168.0.66",
                "receiver": "--decision-verification 192.168.0.66 none",
                "both": "--decision-verification 192.168.0.66 192.168.0.66"}


def run(tb, dry):
    iterations, pause, warmup, steady = (20, 3.0, 1000, 2000) if dry else (500, 3.0, 10000, 2000)
    policies = {"static": static_policies("PT1S"), "dynamic": dynamic_policies()}
    summary = []
    for verification in ("none", "sender", "receiver", "both"):
        try:
            tb.start("A-%s" % verification, policies["static"], attributes("PT1S", "PT0.5S"), verifier=True,
                     dep_arguments="--idle-timeout 1 %s" % VERIFICATION[verification])
            tb.log("PDP warm-up:", tb.flows(30000, warmup, 200))
        except Exception as exception:
            tb.log("!!! start of", verification, "failed:", repr(exception))
            continue
        for kind in ("static", "dynamic"):
            label = "a_%s_%s" % (kind, verification)
            try:
                tb.set_policies(policies[kind], label)
                time.sleep(4)
                steady_result = tb.rtt(label + "_steady", steady)
                tb.sniff_start(label, int(iterations * (pause + 0.1)) + 300)
                begin = time.time()
                first = tb.rtt(label, iterations, pause, per_exchange=0.02)
                end = time.time()
                pdp_wire, verifier_wire = tb.service_times(tb.sniff_stop(label))
                baseline = steady_result["median"]
                overhead = [r - baseline for r in first["roundTripTimes"]]
                row = dict(policies=kind, verification=verification, exchanges=len(first["roundTripTimes"]),
                           lost=first["lost"], steady_median_ms=baseline,
                           overhead_median_ms=percentile(overhead, 0.5), overhead_p99_ms=percentile(overhead, 0.99),
                           pdp_service_median_us=percentile(pdp_wire, 0.5), pdp_requests=len(pdp_wire),
                           verifier_service_median_us=percentile(verifier_wire, 0.5), verifier_requests=len(verifier_wire),
                           access_requests=[tb.count_log(h, "pep.log", "Access request sent", begin, end) for h in (DEP1, DEP2)],
                           discarded=[tb.count_log(h, "pep.log", "discarded", begin, end) for h in (DEP1, DEP2)])
                summary.append(row)
                tb.log(json.dumps(row))
            except Exception as exception:
                tb.log("!!! configuration", kind, verification, "failed:", repr(exception))
                summary.append(dict(policies=kind, verification=verification, failed=repr(exception)))
    (tb.out / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    testbed = Testbed(sys.argv[1], crypto="HMAC")
    try:
        run(testbed, "--dry" in sys.argv)
    except Exception as exception:
        testbed.log("!!! experiment A failed:", repr(exception))
    finally:
        testbed.shutdown()
        testbed.log("=== experiment A done")

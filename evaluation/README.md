# Performance Evaluation of RTS-ABAC

This directory contains the programs, configurations, and results of the performance analysis of RTS-ABAC (Sec. 4.1
of the manuscript). The experiments of the second revision are run by the scripts in `experiments/`, and their
results are stored in `results/`. The remaining directories hold the tools the scripts use and the material of
earlier versions of the manuscript.

| Directory | Content |
|---|---|
| `experiments/` | Runners of the experiments A to D, the campaign runner, testbed control, and the packet sniffer |
| `results/<YYYY-MM-DD_HH-MM>/` | Results of one campaign, named after its start, with one subdirectory per experiment |
| `rtt-estimation/` | RTT benchmark: `ActiveEntity.py` (measures), `PassiveEntity.py` (mirrors), plotting scripts |
| `flow-generator/` | `FlowGenerator.py`, which sends one datagram to each of a range of UDP ports to create flows |
| `policies/`, `attributes/`, `load_experiments/`, `pcap-test/`, `python-cryptography-performance-evaluation/`, `rtt-estimation/results/` | Material and results of earlier versions of the manuscript |

## Testbed

The testbed consists of five Raspberry Pi 5 and the workstation that runs the experiments (`192.168.0.100`). The protected entities are connected to the network only through their DEP, which runs as a
bump-in-the-wire between its interfaces `eth0` (network) and `eth1` (entity, USB Ethernet adapter).

| Host | Address | Role |
|---|---|---|
| strawberry | `192.168.0.60` | DEP 1, protects the active entity |
| cranberry | `192.168.0.61` | DEP 2, protects the passive entity |
| lingonberry | `192.168.0.62` | Active entity (RTT benchmark client, flow generator, iperf3 client) |
| gooseberry | `192.168.0.63` | Passive entity (RTT benchmark mirror, iperf3 server) |
| huckleberry | `192.168.0.64` | PDP; additionally AASP `.65`, verifying PDP `.66`, and PASP `.67` |

The addresses, including the MAC addresses of the entities that the flow patterns of the policies state, are
defined at the top of `experiments/testbed.py`.

The additional addresses of huckleberry are added by the runner at the start of a configuration and removed at the
end (`ip addr`, not persistent). All components and measurement programs run with real-time round-robin scheduling
at priority 99 on the cores 1-3 (`sudo chrt -r 99 taskset -c 1-3`), as core 0 handles the interrupts of the network
interfaces (see "Running the Components" in the main README). The runner sets the CPU frequency governor of all
cores of all five Raspberry Pi to `performance`, i.e. a fixed clock of 2.4 GHz, at each start of the components:
on the DEPs and the host of the PDP, PASP, and AASP before the components start, as they check it when they start,
and on the entities afterwards, as the workstation reaches them only while the DEPs run. It restores the default
`ondemand` at the end of each experiment (`Testbed.set_governor`, not persistent). The
campaigns up to `2026-11-29_08-39` ran with `ondemand`, which varies the clock between 1.5 and 2.4 GHz. The runner
also switches off the generic receive offload (GRO) of both interfaces of both DEPs before it starts them, and
switches it on again at the end of each experiment (`Testbed.set_receive_offload`, not persistent), as the DEPs
cannot forward the TCP segments that the kernel merges. The campaigns up to `2026-12-11` ran with GRO: their UDP
load was not merged (`rx-udp-gro-forwarding` is off), but TCP connections through the DEPs, e.g. SSH to the entities
and the control connection of iperf3, lost merged segments, which probably caused the delays of about two to four
minutes in some runs. The workstation reaches the entities through the SSH bypass of the DEPs, i.e. only while the
DEPs run.

## Running a Campaign

Prerequisites: the jars are built (`./gradlew jar` with JDK 21), the testbed is attached, the workstation does not
suspend, and nothing else uses the testbed. Then:

    cd evaluation/experiments
    setsid nohup python3 -u campaign.py > campaign.out 2>&1 < /dev/null &

Options: `--only=D,B,A,C` runs a subset, `--dry` runs shortened versions (into `results/<start>-dry/`), and
`--out=<directory>` selects another output directory. The campaign

1. checks that the DEPs and huckleberry are reachable and stops all components and entities;
2. deploys `pep.jar` to both DEPs and `pdp.jar`, `pasp.jar`, and `aasp.jar` to huckleberry, and records the Git
   revision, the uncommitted changes, the CPU frequency governor, and the checksums of the deployed jars in
   `environment.txt` and `environment.diff`;
3. runs the experiments D, B, A, and C, each as a process of its own with a timeout (D 3 h, B 2 h, A 5 h, C 5 h),
   so that a failing experiment does not prevent the following ones;
4. stops all components and entities, restores the default governor and receive offload, and removes the additional
   addresses.

A full campaign takes more than 8 h. Each experiment can also be run on its own:
`python3 exp_<x>.py <output directory> [--dry]`.

## Results Layout

Each experiment directory contains:

| File | Content |
|---|---|
| `run.log` | Progress and one JSON line per measured configuration |
| `console.log` | Standard output and error of the runner |
| `summary.json` | The results of all configurations, as used for the manuscript |
| `<label>.json` | One run of the RTT benchmark: all round-trip times in ms (`roundTripTimes`), lost exchanges, and statistics |
| `policies-<name>.json`, `attributes-<name>.json` | The policy and attribute documents given to the PASP and AASP |
| `logs/<configuration>/` | Logs of both DEPs (`dep1-pep.log`, `dep2-pep.log`), PDP, verifying PDP, PASP, and AASP; each line starts with the Unix time at which it was written |
| `captures/` (A, B) | Packets of the access control protocol at huckleberry: time stamp of the kernel, direction, addresses, ports, and length |
| `iperf/` (C) | iperf3 result documents including the server output |
| `counters/` (C) | CPU times, UDP counters, and packet counters of the DEPs before, during, and after each iperf3 run, and the frame lengths of the calibration |
| `cpu/` (D) | Clock, temperature, and throttling state of all Raspberry Pi every 5 s, one file per configuration and host (`<label>-<host>.log`) |

The RTT benchmark `ActiveEntity.py <destination> <port> <readings> <label> [<wait> [<receive timeout> [<pause>]]]`
sends five initial messages, which are not measured, waits `<wait>` seconds (0 in all experiments), and then performs
`readings` sequential exchanges with a pause of `<pause>` seconds between two of them (default 0); it writes
`<label>.json` (layout in the main README). An exchange whose reply does not arrive within the receive timeout
(default 5 s) counts as lost.

## Experiments

All experiments use the two granting policies of the performance analysis, one per direction of the exchange
between the active and the passive entity (fully specified Ethernet flow patterns, nexthop the DEP of the receiving
entity), unless stated otherwise. *Static* policies have a maximum validity (`maxValidity`); *dynamic* policies
instead have an auxiliary precondition on the attribute `intruded` that the AASP vouches for (`validity`), so that
the PDP refreshes and the DEPs renew the decisions during a run. Components are not restarted between configurations
that differ only in their policies, so that their runtime environments stay warm; policies change through the policy
document, which the PASP observes.

### D: Enforcement Overhead (Table 3)

Question: how much latency does RTS-ABAC add to a message exchange, and how does it depend on the authentication
algorithm?

- Configurations: None (DEPs forward all frames, `-f`), NoOp (no signature), HMAC (`HmacSHA512/256`), Ed25519,
  RSA-2048 (`SHA512withRSA`); static policies valid for 2 h, i.e. no renewal during a run.
- Procedure per configuration: restart of all components, 2 x 10000 discarded exchanges (warm-up of the DEPs, whose
  just-in-time compilation is incomplete after 2 x 1000), then 100000 measured exchanges without pause.
- Results (`summary.json`): mean, median, standard deviation, minimum, maximum, range, mid-range, 99th and 99.9th
  percentile in ms, and the number of exchanges within 6, 40, 200, and 1000 ms, i.e. twice the transfer times of the
  message types 1A/4, 1B, 2, and 3 (P5).
- Files: `d_<configuration>.json`, `d_<configuration>_warmup<1|2>.json`.

### B: Decisions per Flow and Flows per DEP (Section 4.1, "Enforcement Overhead")

Question: does the enforcement overhead depend on the number of decisions that match a flow, or on the number of
flows whose decisions a DEP caches? And how long does the PDP take to answer with many policies?

- NoOp authentication, as in the corresponding row of D; only the PDP runs (no verifying PDP).
- Warm-up: 10000 flows to ports without a policy (UDP 40000-49999), which the PDP answers with the default denial.
  The DEPs run with `--idle-timeout 60`, and the runner waits 130 s, so that these flows are neither renewed nor
  cached when the measurement starts. Then 2 x 10000 discarded exchanges.
- Config 1, k in {1, 2, 5, 10}: k granting decisions per direction match the measured flow (UDP port 8100 + k):
  nested flow patterns of increasing specificity (UDP destination port; plus IPv4 protocol; plus source address;
  plus both ports), and above four, conflicting copies of the most specific pattern. All of them resolve to the same
  next hop, so that the DEP derives a composite decision. Each k has a flow of its own, as a cached session
  initialization states the policy set of its time.
- Config 2, n in {1, 5, 10, 50, 100, 250, 500, 1000, 5000, 10000}: one policy per flow for n flows, i.e. the measured
  flow (UDP port 8000) and n - 1 further flows (UDP destination ports from 20000). The policies are added
  incrementally through the policy document; the flow generator then sends two datagrams to each new port (two
  passes at 200 flows/s), so that both DEPs cache the decisions of all n flows. The DEP logs confirm the number of
  cached flows (`caches` in `summary.json`).
- 100000 measured exchanges per k and n; PDP service times of the newly generated flows per n, from the packet
  capture (`pdp_service_median_us`, `pdp_service_p99_us`, `pdp_requests`).
- Files: `b_k<k>.json`, `b_n<n>.json`, `captures/sniff-b_flows_n<n>.txt`, `policies-B-k<k>.json`, `policies-B-n<n>.json`.

### A: Access Request, Session Initialization, and Verification Overhead (Table 5)

Question: how much does the first exchange of a flow take longer, i.e. one that awaits an access request and a
session initialization per direction, with and without access decision verification?

- HMAC authentication; PASP, AASP, PDP, and verifying PDP run in all configurations.
- Every measured exchange is the first of both of its flows: the DEPs cease renewing a flow after 1 s without frames
  (`--idle-timeout 1`), all decisions are valid for 1 s (static: `maxValidity` 1 s; dynamic: attribute validity 1 s,
  refreshed every 0.5 s), and the benchmark pauses 3 s between two exchanges.
- Configurations: {static, dynamic} x {no verification, sending DEP (`--decision-verification none 192.168.0.66`),
  receiving DEP (`--decision-verification 192.168.0.66 none`), both}. All components restart per verification
  setting; the PDP is warmed up with 10000 generated flows (UDP 30000-39999) after each start.
- Procedure per configuration: 2000 exchanges without pause as the steady-state baseline, then 500 measured first
  exchanges. Session initialization overhead = RTT of a first exchange minus the baseline median.
- PDP service time: from the receipt of an access or verification request of a DEP at the interface of huckleberry
  to the transmission of the next message to that DEP, over all requests during the 500 exchanges (including
  renewals). The counts of access requests and discarded frames of both DEPs come from their logs.
- Files: `a_<policies>_<verification>.json` (first exchanges), `a_<policies>_<verification>_steady.json`,
  `captures/sniff-a_<policies>_<verification>.txt`.

### C: Throughput Bounds (Table 4)

Question: which frame rate and bandwidth do the DEPs sustain, what limits them, and how does load affect the latency
of a concurrent exchange?

- Variants: static policies (valid for 2 h) with HMAC (`static`) and with NoOp authentication (`static-noop`),
  dynamic policies (validity 5 s, refresh 1 s) with HMAC (`dynamic`), and the DEPs forwarding all frames as a
  baseline (`forwarding`). `--variants=<variant>,...` selects some of them.
- Load: iperf3 sends UDP datagrams of 150 B from the active to the passive entity at a fixed rate (client and server
  with RR 99 on the cores 1-3). `--length=<bytes>` sets another length, e.g. 1472 B, the largest one whose frame fits
  the MTU of 1500 B. Concurrently, the RTT benchmark measures a second flow with exchanges 10 ms apart (2500 per run
  of 30 s, 5000 per run of 60 s). A run is sustained if iperf3 sent at least 98 % of the datagrams and at most
  0.1 % were lost.
- Warm-up: discarded runs of 60 s each at 2000, 4000, 6000, and 8000 frames/s. A single run at 4000 frames/s was not
  enough: afterwards, the DEP without a thread pool lost 2.1 % and 1.1 % at 10000 frames/s, but sustained
  9800 frames/s shortly after.
- Search: runs of 30 s in steps of 10000 frames/s from 10000 (cap 150000) until a run is not sustained, then
  bisection between the last sustained and the first failed rate, rounded to 200, until both are 200 apart. A
  search run that is not sustained is repeated once, and the rate counts as failed only if the repetition fails as
  well.
- Confirmation: five runs of 60 s at the highest rate the search passed. If one of them is not sustained, the rate is
  lowered by 200 and five runs start again, at most 15 times. The maximum is the highest rate at which all five runs
  are sustained.
- Pause: each run that is not sustained is followed by a pause of 70 s. An overloaded DEP starts additional threads
  in its cached thread pool, which end only after 60 s idle. `run.log` records the thread counts of the JVMs before
  and after each pause.
- Calibration: after the warm-up, the active entity sends 5000 frames/s for 20 s without the RTT benchmark, and DEP 1
  records the lengths of 1000 whole frames it sends to DEP 2 (forwarding: to the passive entity). They give the bytes
  and IP packets per frame on the link between the DEPs, i.e. the overhead of the encapsulation, and the frame rate
  that fills this link of 1 Gbit/s, counting 24 B per packet beyond the frame (frame check sequence, preamble, and
  inter-frame gap). The byte counters of the interfaces are not used, as they count the same frames differently: DEP 2
  (`eth0`, received) leaves out the Ethernet header, and DEP 1 (`eth0`, sent) counts a few bytes more than the frame.
- Bandwidth test: after the ladder, iperf3 sends for 30 s without a rate limit (`-b 0`) and without the concurrent
  RTT benchmark. The received throughput is what the DEPs deliver under overload. `--bandwidth-only` runs only the
  warm-up, the calibration, and this test.
- Counters: during each iperf3 run, a helper (`counters.py`) on core 0 of both DEPs reads the CPU times, the UDP
  counters, and the packet counters of the interfaces only on request: before the run, at the start and at the end of
  its steady part, and after it. The steady part begins 5 s after DEP 1 received the first datagram of the load and
  ends 5 s before the load ends (a quarter of the run each in runs shorter than 20 s, e.g. with `--dry`). The CPU load
  and the packet rates are taken over the steady part, and the drops at the UDP receive buffer (`RcvbufErrors`) over
  the whole run. Sampling every second instead appeared to lower the throughput of forwarding DEPs under overload
  (bandwidth test at 1472 B: 398 to 508 Mbit/s in three runs with sampling, 661 and 838 Mbit/s in two runs without).
- Results (`summary.json`): per variant, the payload length (`length`), the calibration (`calibration`: bytes of a
  load frame, bytes and IP packets per frame on the link between the DEPs, and the frame rate that fills this link),
  the highest rate the search passed (`ladder_maximum`), the maximum (`maximum`), the maximum in Mbit/s of the UDP
  payload and of the frames with their headers (`maximum_payload_mbps`, `maximum_frame_mbps`), and the share of the
  link between the DEPs it occupies (`dep_link_utilization`). Per run (`runs`), the lost and sent datagrams, the loss
  in %, whether it was sustained, the median, 99th percentile, maximum, and number within 6 ms of the concurrent
  exchanges, and the counters of both DEPs (`dep1`, `dep2`: CPU load per core in %, received UDP datagrams/s, drops at
  the UDP receive buffer, and packets/s per interface). For the bandwidth test (`bandwidth`), the sent and received
  throughput of the UDP payload in Mbit/s and in frames/s, the loss in %, the counters of both DEPs, and the share of
  the link between the DEPs that the frames sent by DEP 1 occupy.
- Files: `iperf/c_<variant>_<rate>_<run>.json` and `c_<variant>_<rate>_<run>_rtt.json`, where `<run>` is `warmup`,
  `search`, `retry`, or `max0` to `max4`, `iperf/c_<variant>_calibration.json` and `iperf/c_<variant>_bandwidth.json`,
  and the output of the helpers of each run in `counters/<label>-<host>.txt` with `<host>` one of `dep1` and `dep2`.
- Duration: about 2.9 h for the four variants with a cached thread pool in the DEPs (without the calibration and the
  bandwidth test).

Table 4 of the manuscript (`results/2026-11-29_10-55/C`) was measured with the previous procedure (revision
`dcda38a`): HMAC only, without `static-noop`; a discarded run at 4000 frames/s; runs of 60 s at 600, 1200, 1800,
2400, 3000, 4000, and 4800 frames/s, then steps of 1000 until a run was not sustained (cap 40000), then steps of 200
from the last sustained rate; five runs each at 4000 and 4800 frames/s (80 samples per cycle at 50 and 60 Hz); and
the confirmation as above, lowering the rate at most 5 times.

## Campaigns

### `results/2026-11-28_22-33/`: experiments D, B, A, C

Revision `0d215b4`, no uncommitted changes (`environment.txt`). Duration 7.8 h, all experiments completed without
failure. Remarks:

- **D:** the CPU state was not recorded (`cpu/` is empty), as the sampler stopped itself; this is fixed in
  `testbed.py`. The throttling flags of all five Raspberry Pi (`vcgencmd get_throttled`), which accumulate from the
  boot on 2026-11-28 13:21, were `0x0` after the campaign, i.e. no throttling or undervoltage occurred.
- **D, RSA-2048:** a single exchange (number 93119) took 369.8 ms; all others are within 28 ms, without a slow phase.
  This one exchange determines the maximum, range, and mid-range of the row and is the only one above 40 ms.
- **C, dynamic:** one of five runs at 11600 and at 11800 frames/s each lost about 5.5 % of its datagrams in a burst,
  which is why the maximum stepped down to 11400 frames/s.
- **B:** superseded by `2026-11-29_06-29/B`. With more than 1024 flows, the DEPs removed active flows from the set of
  flows they renew (`MAX_REQUESTED_FLOWS`), so that the second pass of the flow generator requested each flow again
  for n = 5000 and 10000 (`pdp_requests` of 8000 and 10000 instead of 4000 and 5000). The measured flow was not
  affected.

### `results/2026-11-29_06-29/`: experiment B

Repetition of B after raising the bound of renewed flows of a DEP from 1024 to 16384 (uncommitted change of
`AuthorizationManager`, see `environment.diff`; the other jars were rebuilt from the same revision). Duration
35.8 min, no failures. The generated flows are requested once each (`pdp_requests` of 4000 and 5000 for n = 5000 and
10000), and both DEPs cache all n flows. Superseded by `2026-11-29_10-55/B`, which runs with a fixed clock.

### `results/2026-11-29_08-39/`: experiment D

Repetition of D with revision `e7f0178`, no uncommitted changes. Duration 58.7 min, no failures, no exchange lost.
Medians and 99th percentiles agree with `2026-11-28_22-33/D` within 0.05 ms; all HMAC exchanges are again within
6 ms (maximum 2.6 ms). Remarks:

- **Rare slow exchanges with public key cryptography:** Ed25519 has four exchanges of 14 to 48 ms (numbers 72894 to
  84342), RSA-2048 seven of 18 to 37 ms (mostly numbers 24270 to 27885). The first campaign has six such RSA-2048
  exchanges, including the one of 369.8 ms. In both runs, exactly one exchange exceeds 40 ms: here, Ed25519
  number 81915 with 47.5 ms.
- **CPU state:** `cpu/cpu-<host>.log` covers RSA-2048 only, as each configuration overwrote the log of the previous
  one; this is fixed in `testbed.py` (one file per configuration). During RSA-2048, all five Raspberry Pi report
  throttling `0x0` at 43 to 51 °C. Their `ondemand` governor varied the clock between 1.5 and 2.4 GHz (the passive
  entity between 1.5 and 1.6 GHz), mostly at about 1.7 GHz.

### `results/2026-11-29_10-55/`: experiments D, B, A, C with the `performance` governor

Revision `dcda38a`; the only uncommitted change is `experiments/campaign.out`, the log of the earlier campaign, which
this campaign overwrote at its start (`environment.diff`). All five Raspberry Pi run at a fixed 2.4 GHz
(`Testbed.set_governor`, confirmed by `D/cpu/`, throttling `0x0` throughout). Duration 7.5 h, all experiments
completed without failure. The results of B, A, and C in the manuscript are from this campaign. Remarks:

- **D:** superseded by `2026-11-29_18-31/D`. Medians and means agree with it within 0.05 ms, but single exchanges are
  delayed in all configurations except None, e.g. HMAC number 69057 by 6.10 ms and NoOp number 19528 by 25.2 ms.
- **B:** three exchanges exceed 6 ms, one at k = 1 (23.0 ms) and two at n = 250 (at most 39.8 ms); all other exchanges
  are within 6 ms.
- **A:** the steady-state baselines of the static configurations are elevated and vary within their run (medians 0.886
  to 1.067 ms, up to 1.27 ms over the first 500 exchanges), as each of them directly follows the restart of the
  components and the warm-up of the PDP. The baselines of the dynamic configurations, measured about 25 min later, are
  stable at 0.871 to 0.872 ms. The cause is not identified; up to then, the DEPs had processed fewer exchanges than
  the 2 x 10000 that warm them up in D. As the overhead is the RTT of a first exchange minus the median of its
  baseline, the static overheads in Table 5 are up to 0.2 ms lower than with a settled baseline of 0.87 ms (median
  without verification 2.41 instead of 2.21 ms). The comparisons in the manuscript are not affected: the first
  exchanges themselves are faster with dynamic than with static policies in all four verification settings (median
  without verification 3.01 instead of 3.28 ms), and the statements on first exchanges within 6 ms rely on their RTTs
  rather than on the overheads.
- **C:** at 4000 and 4800 frames/s, 4 of the 20 runs with RTS-ABAC and 2 of the 10 forwarding runs lose a burst of 34 to
  483 frames, most of them together with a single concurrent exchange of 22 to 36 ms; the losses do not depend on the
  rate (the forwarding baseline sustains 40600 frames/s), i.e. they result from sporadic stalls in the testbed whose
  cause is not identified. The forwarding ladder reached the cap of the runner (`CAP = 40000`, last step 40600), so
  that its maximum is at least 40600 frames/s.

### `results/2026-11-29_18-31/`: experiment D with the `performance` governor

Repetition of D with revision `dcda38a` (same uncommitted `campaign.out` as above). Duration 53.9 min, no failures,
no exchange lost, 2.4 GHz and throttling `0x0` on all five Raspberry Pi throughout. All HMAC exchanges are within 6 ms
(maximum 5.66 ms), all exchanges of all configurations within 40 ms (maximum RSA-2048, 36.0 ms). These are the
results of D in the manuscript. Over the 1.9 million exchanges of this D and of `2026-11-29_10-55/B`, 24 exchanges are
delayed by more than 3 ms beyond the median of their run, three of them by more than 20 ms.

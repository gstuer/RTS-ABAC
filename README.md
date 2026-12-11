# Real-Time Server-Aided Attribute-Based Authorization & Access Control for Substation Automation Systems
RTS-ABAC is a novel real-time server-aided attribute-based authorization and access control approach for time-critical applications. In particular, we tailored
RTS-ABAC to the strict timing constraints inherent to the protocols employed in substation automation systems (SAS), especially the protocols GOOSE and SV. By conducting a laboratory-based performance and applicability analysis, we were able to demonstrate that our approach is a feasible solution for SAS environments, not only security-wise and performance-wise, but also cost-wise and due to its highly-compatible BITW concept. The BITW concept enables our approach to enhance the communication security in newly constructed and retrofitted digital substations.

If you have any further questions, please feel free to reach out to us!

## Running the Components
We run all components with real-time round-robin scheduling at priority 99 (`chrt -r 99`) and pinned to the cores 1-3 (`taskset -c 1-3`). Both settings are inherited by all threads of a JVM. The PASP, the AASP, and the PDP may share one host, each with an address of its own (see *Sharing a host* below):
```
sudo chrt -r 99 taskset -c 1-3 java -jar pasp.jar --authentication localhost --crypto HmacSHA512/256 --policies policies.json --bind 192.168.0.67
sudo chrt -r 99 taskset -c 1-3 java -jar aasp.jar --authentication localhost --crypto HmacSHA512/256 --attributes attributes.json --provider 192.168.0.65
sudo chrt -r 99 taskset -c 1-3 java -jar pdp.jar --authentication localhost --crypto HmacSHA512/256 --pasp 192.168.0.67 --bind 192.168.0.64
sudo ethtool -K eth0 gro off && sudo ethtool -K eth1 gro off
sudo chrt -r 99 taskset -c 1-3 java -jar pep.jar -i eth0 -s eth1 --authorization 192.168.0.64 --authentication localhost --crypto HmacSHA512/256
```
A DEP optionally verifies its session initializations (`--decision-verification <incoming PDP> <outgoing PDP>`, `none` disables a direction), stops renewing a flow after an idle period other than the default of 300 s (`--idle-timeout <seconds>`), or forwards all traffic without access control (`-f`). The measurement tools of the performance analysis run with the same prefix.

- **Priority:** at normal priority, a DEP thread that is delayed by other tasks of its host lets the receive buffer of its socket overflow, so that frames are lost in bursts at high frame rates. At priority 99, the components preempt all tasks of normal priority. The real-time throttling of the kernel remains active, i.e. real-time tasks cannot monopolize a core.
- **Cores:** the components are kept off the core that handles the interrupts of the network interfaces, as the kernel processes received frames on that core (receive softirq), which a real-time task of priority 99 would otherwise delay.
- **Clock:** we set the CPU frequency governor of all cores of all hosts to `performance` before starting the components (`echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor`, not persistent across reboots), so that a Raspberry Pi 5 runs at a fixed 2.4 GHz. With the default `ondemand` governor, the clock varies between 1.5 and 2.4 GHz depending on the load, which makes the processing time of a frame depend on the current clock: with RSA-2048 signatures, for instance, the median RTT of the performance analysis is 13.0 ms with `ondemand` (bimodal around 11 and 13 ms) and 9.4 ms with `performance`. To restore the default, write `ondemand` instead.
- **Receive offload:** we switch off the generic receive offload (GRO) of both interfaces of a DEP before starting it (`sudo ethtool -K eth0 gro off`, likewise for `eth1`, not persistent across reboots). With GRO, the kernel merges received TCP segments into one packet that exceeds the MTU before the DEP captures it, and the DEP cannot send this packet at its other interface (`pcap_sendpacket(): send: Message too long`), so that TCP connections through the DEP lose the merged segments and have to retransmit them. In our testbed, TCP (iperf3, 30 s) through the DEPs reached 4.0 Mbit/s with GRO and 132.4 Mbit/s without (static policies, HMAC), and 6.1 and 708.3 Mbit/s with the DEPs forwarding all traffic. A DEP warns at its start if an offload that merges received TCP segments or UDP datagrams is enabled at one of its interfaces. To restore the default, write `on` instead.
- **Checks at start:** each component warns when it starts if it runs without real-time scheduling, on a core with a governor other than `performance`, or on a core that handles the reception at one of the interfaces it uses, i.e. the receive interrupts in `/proc/interrupts` (for a USB network interface, those of its USB host controller) or the receive packet steering (`/sys/class/net/<interface>/queues/rx-*/rps_cpus`). A busy component on such a core delays the receive processing of the kernel. A DEP checks both of its interfaces, the other components the interface of the address they are bound to.

**Why the cores 1-3, and when this is not correct:** the kernel does not run on core 0 only, but the receive processing of a network interface runs on the core that handles its interrupts. On our Raspberry Pi 5 hosts, this is core 0 for both network interfaces, because the interrupts are delivered to the first core of their affinity mask, `irqbalance` is not running, each interface has a single receive queue, and receive packet steering (RPS) is disabled. The cores 1-3 are therefore a consequence of these defaults rather than a general rule. On other hardware, e.g. an x86 host running `irqbalance` with a multi-queue network interface, the interrupts are spread across several cores, so that `taskset -c 1-3` may pin the components onto exactly those cores. Check which cores handle the interrupts (`/proc/interrupts`, `/proc/irq/<irq>/smp_affinity_list`) and whether RPS moves the receive processing (`/sys/class/net/<interface>/queues/rx-*/rps_cpus`), and pin the components to the remaining cores. To make the separation independent of the defaults, set the affinity of the network interrupts explicitly, e.g. `echo 0 > /proc/irq/<irq>/smp_affinity_list`.

## Access Control Policies
The access control policies are administered by a policy administration and storage point (PASP), which reads them from a JSON document and distributes them to the policy decision points (PDPs):
```
java -jar pasp.jar --authentication localhost --crypto HmacSHA512/256 --policies policies.json
java -jar pdp.jar --authentication localhost --crypto HmacSHA512/256 --pasp <address of the PASP>
```
```json
{
  "pdps": ["192.168.0.64"],
  "policies": [
    {
      "id": "sampled-values",
      "action": "GRANT",
      "nexthop": ["192.168.0.61"],
      "maxValidity": "PT2H",
      "flow": {
        "type": "ethernet",
        "source": "2c:cf:67:a8:51:24",
        "destination": "01:0c:cd:04:00:01",
        "etherType": "0x88BA"
      }
    },
    {
      "id": "station-bus",
      "action": "GRANT",
      "nexthop": ["192.168.0.61"],
      "flow": {
        "type": "ethernet",
        "source": "2c:cf:67:a8:51:24",
        "enclosed": {"type": "ipv4", "enclosed": {"type": "tcp", "destinationPort": 102}}
      },
      "auxiliary": [
        {
          "type": "not",
          "operand": {
            "type": "numeric",
            "attribute": "intruded",
            "provider": "192.168.0.65",
            "operator": "EQUAL",
            "value": 1
          }
        }
      ]
    }
  ]
}
```
- **Flow pattern:** the layers `ethernet` (`source`, `destination`, `etherType`), `ipv4` (`source`, `destination`, `protocol`), and `tcp` or `udp` (`sourcePort`, `destinationPort`), nested from the lowest to the highest layer via `enclosed`. A pattern may start at any layer, and a field that is not stated is unconstrained. A pattern matching more specifically takes precedence, and conflicting patterns are combined into a composite decision.
- **Auxiliary precondition:** a list of predicates that all have to hold. A predicate is `numeric` (`attribute`, `provider`, `operator` as `EQUAL`, `LESS_THAN`, or `GREATER_THAN`, and `value`), or a connective `and`, `or`, `xor` with a list of `operands`, or `not` with one `operand`.
- **Maximum time of validity:** a policy without an auxiliary precondition is static and states `maxValidity` instead, as an ISO-8601 duration of at least one second.
- **Restriction to some PDPs:** a policy applies to all `pdps` of the document unless it states a list `pdps` of its own, so that PDPs may administer deviating policy sets.

**Changing policies:** the PASP observes the document. If it is changed, the PASP distributes the created, modified, and removed policies via an incremental policy exchange, and a document that is not valid is rejected and reported. An access decision stays in effect at a DEP until its period of validity elapses, so that a change takes effect within the period of validity of the decisions already issued. If a flow received the default denial because no policy matched, a new policy takes effect once that denial expires, i.e. within 60 s.

**Sharing a host:** all components use the UDP ports 10000 and 10001. To run several of them on one host, assign each one an address of its own, e.g. by adding an address to the network interface (`ip addr add 192.168.0.65/24 dev eth0`), and pass it as `--bind <address>` to a PASP or PDP. An AASP always binds to its `--provider` address, as a PDP accepts attribute values only from their provider. A DEP sends its payload exchange messages from port 10002.

**Restarting:** a component generates its keys when it starts, and its peers keep the key they obtained. Stop all components before restarting one of them, and start the PASP and AASP, then the PDP, then the DEPs. A PDP and a PASP can be started in any order.

## Performance Analysis
The performance analysis of the manuscript (Section 4.1) comprises four experiments, which the scripts in [evaluation/experiments](evaluation/experiments) run from a workstation on five [Raspberry Pi 5 8GB](https://www.raspberrypi.com/products/raspberry-pi-5), interconnected via Ethernet.
The testbed, the procedure of each experiment, and remarks on each campaign are described in [evaluation/README.md](evaluation/README.md).
If you do not use the same IP and MAC addresses as we did, replace them at the top of [evaluation/experiments/testbed.py](evaluation/experiments/testbed.py).

### Results
The results in the manuscript are from the following campaigns, whose directories also contain the policy and attribute documents, the logs of all components, and the round-trip times of all measured exchanges:

| Experiment | Manuscript | Results |
|---|---|---|
| D: Enforcement overhead | Table 3 | [evaluation/results/2026-11-29_18-31/D](evaluation/results/2026-11-29_18-31/D) |
| B: Decisions per flow and flows per DEP | Section 4.1, "Enforcement Overhead" | [evaluation/results/2026-11-29_10-55/B](evaluation/results/2026-11-29_10-55/B) |
| C: Throughput bounds | Table 4 | [evaluation/results/2026-11-29_10-55/C](evaluation/results/2026-11-29_10-55/C) |
| A: Access request, session initialization, and verification overhead | Table 5 | [evaluation/results/2026-11-29_10-55/A](evaluation/results/2026-11-29_10-55/A) |

The `summary.json` of each experiment states the values as used in the manuscript.
The other campaigns in [evaluation/results](evaluation/results) are earlier repetitions, and [evaluation/rtt-estimation/results](evaluation/rtt-estimation/results) holds the results of earlier versions of the manuscript. The `performance_analysis_*` targets of the [Makefile](Makefile) also belong to these earlier versions.
Each run of the RTT benchmark is represented by a result file in the JSON format.
#### Result File Layout
```json
{
  "label": "Label used to identify analysis run (typically authentication algorithm)",
  "lost": "Number of lost packets",
  "pps": "Number of sequential packets per second",
  "mean": "Mean RTT in ms",
  "median": "Median RTT in ms",
  "standardDeviation": "Standard deviation of the RTT in ms",
  "max": "Max RTT in ms",
  "min": "Min RTT in ms",
  "minMaxMidrange": "Non-trimmed central value between max and min RTT",
  "minMaxRange": "Difference of max and min RTT",
  "lowLatencyReadings": "Number of readings with RTT ≤ 6 ms",
  "mediumLatencyReadings": "Number of readings with RTT ≤ 40 ms",
  "highLatencyReadings": "Number of readings with RTT ≤ 200 ms",
  "veryHighLatencyReadings": "Number of readings with RTT ≤ 1000 ms",
  "roundTripTimes": "Time-ordered array of raw RTT readings"
}
```

## Publications
- Moritz Gstür. 2025. Certificateless Attribute-Based Server-Aided Cryptosystem for Substation Automation Systems
(CASC-SAS). Master’s thesis. Karlsruher Institut für Technologie (KIT). doi:[10.5445/IR/1000182038](https://doi.org/10.5445/IR/1000182038)

- Moritz Gstür, Gustav Keppler, Mohammed Ramadan, Ghada Elbez, and Veit Hagenmeyer. 2026. RTS-ABAC: Real-Time Server-Aided Attribute-Based Authorization & Access Control for Substation Automation Systems. arXiv preprint. doi:[10.48550/arXiv.2603.23012](https://doi.org/10.48550/arXiv.2603.23012)

- More are already in progress...

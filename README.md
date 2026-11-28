# Real-Time Server-Aided Attribute-Based Authorization & Access Control for Substation Automation Systems
RTS-ABAC is a novel real-time server-aided attribute-based authorization and access control approach for time-critical applications. In particular, we tailored
RTS-ABAC to the strict timing constraints inherent to the protocols employed in substation automation systems (SAS), especially the protocols GOOSE and SV. By conducting a laboratory-based performance and applicability analysis, we were able to demonstrate that our approach is a feasible solution for SAS environments, not only security-wise and performance-wise, but also cost-wise and due to its highly-compatible BITW concept. The BITW concept enables our approach to enhance the communication security in newly constructed and retrofitted digital substations.

If you have any further questions, please feel free to reach out to us!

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

**Sharing a host:** all components use the UDP ports 10000 and 10001. To run several of them on one host, assign each one an address of its own with `--bind <address>`, e.g. by adding an address to the network interface (`ip addr add 192.168.0.65/24 dev eth0`). The address also identifies the component, e.g. as `--provider` of an AASP. A DEP sends its payload exchange messages from port 10002.

**Restarting:** a component generates its keys when it starts, and its peers keep the key they obtained. Stop all components before restarting one of them, and start the PASP and AASP, then the PDP, then the DEPs. A PDP and a PASP can be started in any order.

The JVM of a DEP should be kept off the core that handles the interrupts of the network interfaces (`taskset -c 1-3`), as its egress thread otherwise loses capacity at high frame rates.

## Performance Analysis
### Run Analysis
To reconduct the performance analysis you require five independent computers, we used five [Raspberry Pi 5 8GB](https://www.raspberrypi.com/products/raspberry-pi-5), interconnected via Ethernet.
Regarding the commands to be executed to run the analysis, please refer to the performance analysis targets "performance_analysis_*" within the [Makefile](https://github.com/gstuer/RTS-ABAC/tree/main/Makefile) for further information.

Note: The ABAC policies of the performance analysis are stated in [evaluation/policies](evaluation/policies), and a policy administration and storage point (PASP) distributes them to the PDP as described below.
Please note that, if you do not use the same MAC and IP addresses as we did, you have to replace the addresses accordingly. The same applies for the commands within the [Makefile](https://github.com/gstuer/RTS-ABAC/tree/main/Makefile).
The pre-configured data plane of the performance analysis uses the following configuration (Hostname<IP, MAC, RTS-ABAC Role>):

**Lingonberry**<None, 2c:cf:67:a8:51:24, Active Entity> UDP--> **Strawberry**<192.168.0.60, Not relevant, Policy Enforcement Point (PEP)> RTS-ABAC--> **Cranberry**<192.168.0.61, Not relevant, Policy Enforcement Point (PEP)> UDP--> **Gooseberry**<None, 2c:cf:67:a8:51:7e, Passive Entity> (and vice-versa!)

Additionally, a policy decision point (PDP) needs to be deployed (**Huckleberry**<192.168.0.64, Not relevant, PDP>) and connected via Ethernet to **Strawberry** and **Cranberry**.

### Results
You can find the latest results of the RTS-ABAC performance analysis [here](https://github.com/gstuer/RTS-ABAC/tree/main/evaluation/rtt-estimation/results/rts-abac).
Each run of the performance analysis is represented by a result file in the JSON format.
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

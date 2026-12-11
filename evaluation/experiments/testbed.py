"""Control of the RTS-ABAC performance testbed for the experiments of the second revision.

Hosts (user pi, passwordless sudo): DEP 1 strawberry .60, DEP 2 cranberry .61, active entity lingonberry .62, passive
entity gooseberry .63, and huckleberry .64, which runs the PDP (.64), the AASP (.65), the verifying PDP (.66), and the
PASP (.67) on addresses of their own. All components and measurement programs run with real-time round-robin
scheduling at priority 99 on the cores 1-3, as the interrupts of the network interfaces are handled by core 0.
"""
import json
import pathlib
import re
import subprocess
import threading
import time

REPOSITORY = pathlib.Path(__file__).resolve().parents[2]
EXPERIMENTS = pathlib.Path(__file__).resolve().parent
NET = "192.168.0."
DEP1, DEP2, ACTIVE, PASSIVE, HUCK = "60", "61", "62", "63", "64"
PDP, AASP, VERIFIER, PASP = NET + "64", NET + "65", NET + "66", NET + "67"
LINGON, GOOSE = "2c:cf:67:a8:51:24", "2c:cf:67:a8:51:7e"
RT = "sudo chrt -r 99 taskset -c 1-3"
# CPU frequency governor during the measurements; the default governor of the Raspberry Pi OS is restored afterwards
GOVERNOR, DEFAULT_GOVERNOR = "performance", "ondemand"
# Generic receive offload (GRO) of both interfaces of the DEPs during the measurements: with GRO, the kernel merges
# received TCP segments into packets that exceed the MTU, which a DEP cannot forward. The default of the Raspberry Pi OS
# is restored afterwards.
RECEIVE_OFFLOAD, DEFAULT_RECEIVE_OFFLOAD = "off", "on"
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
SCP = ["scp", "-q", "-o", "BatchMode=yes"]
CRYPTO = {"None": "NoOperation", "NoOp": "NoOperation", "HMAC": "HmacSHA512/256", "Ed25519": "Ed25519",
          "RSA-2048": "SHA512withRSA"}


def ethernet(source, destination, enclosed=None):
    flow = {"type": "ethernet", "source": source, "destination": destination, "etherType": "0x0800"}
    if enclosed is not None:
        flow["enclosed"] = enclosed
    return flow


def udp(destination_port):
    return {"type": "ipv4", "enclosed": {"type": "udp", "destinationPort": destination_port}}


def grant(identifier, flow, nexthop, validity=None, auxiliary=None):
    policy = {"id": identifier, "action": "GRANT", "nexthop": [nexthop], "flow": flow}
    if auxiliary is None:
        policy["maxValidity"] = validity
    else:
        policy["auxiliary"] = auxiliary
    return policy


def not_intruded():
    return [{"type": "not", "operand": {"type": "numeric", "attribute": "intruded", "provider": AASP,
                                        "operator": "EQUAL", "value": 1}}]


def static_policies(validity):
    """The two granting policies of the performance analysis, one per direction."""
    return {"pdps": [PDP, VERIFIER], "policies": [
        grant("forward", ethernet(LINGON, GOOSE), NET + DEP2, validity),
        grant("reverse", ethernet(GOOSE, LINGON), NET + DEP1, validity)]}


def dynamic_policies():
    """The two granting policies with an auxiliary precondition on the attribute intruded of the AASP."""
    return {"pdps": [PDP, VERIFIER], "policies": [
        grant("forward", ethernet(LINGON, GOOSE), NET + DEP2, auxiliary=not_intruded()),
        grant("reverse", ethernet(GOOSE, LINGON), NET + DEP1, auxiliary=not_intruded())]}


def attributes(validity, refresh):
    return {"attributes": [{"name": "intruded", "type": "LongAttribute", "validity": validity, "refresh": refresh,
                            "source": {"type": "constant", "value": "0"}}]}


def percentile(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))] if values else None


class Testbed:
    def __init__(self, out, crypto="HMAC"):
        self.out = pathlib.Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.crypto = crypto
        self.log_tag = None
        self._cpu_stop = None

    # -- basics ---------------------------------------------------------------------------------------------------
    def log(self, *args):
        line = "%s %s" % (time.strftime("%H:%M:%S"), " ".join(str(a) for a in args))
        print(line, flush=True)
        with open(self.out / "run.log", "a") as file:
            file.write(line + "\n")

    def pi(self, host, command, timeout=120):
        return subprocess.run(SSH + ["pi@" + NET + host, command], capture_output=True, text=True,
                              timeout=timeout).stdout.strip()

    def put(self, local, host, remote):
        subprocess.run(SCP + [str(local), "pi@%s%s:%s" % (NET, host, remote)], timeout=120, check=True)

    def get(self, host, remote, local):
        subprocess.run(SCP + ["pi@%s%s:%s" % (NET, host, remote), str(local)], timeout=300)

    def launch(self, host, jar_arguments, logfile):
        self.pi(host, "setsid nohup bash -c '%s ./jdk-25.0.2/bin/java -jar %s 2>&1 | python3 -u ts.py > %s'"
                      " > /dev/null 2>&1 < /dev/null & true" % (RT, jar_arguments, logfile))

    # -- components -----------------------------------------------------------------------------------------------
    def stop_components(self):
        for host in (DEP1, DEP2):
            self.pi(host, "sudo pkill -x java; true")
        self.pi(HUCK, "sudo pkill -f '[j]ar pdp'; sudo pkill -f '[j]ar aasp'; sudo pkill -f '[j]ar pasp'; true")
        time.sleep(2)

    def stop_entities(self):
        for host in (ACTIVE, PASSIVE):
            self.pi(host, "sudo pkill -f '[P]assiveEntity'; sudo pkill -f '[A]ctiveEntity'; sudo pkill -f '[F]lowGenerator';"
                          " sudo pkill -x iperf3; true")

    def aliases(self, add):
        verb = "add" if add else "del"
        self.pi(HUCK, "for a in 65 66 67; do sudo ip addr %s 192.168.0.$a/24 dev eth0 2>/dev/null; done; true" % verb)

    def set_policies(self, document, name):
        path = self.out / ("policies-%s.json" % name)
        path.write_text(json.dumps(document, indent=2))
        self.put(path, HUCK, "exp-policies.tmp")
        # Renamed atomically, as the PASP observes the document
        self.pi(HUCK, "mv exp-policies.tmp exp-policies.json")

    def collect_logs(self, tag=None):
        tag = tag or self.log_tag
        if tag is None:
            return
        directory = self.out / "logs" / tag
        directory.mkdir(parents=True, exist_ok=True)
        for host, name in ((DEP1, "pep.log"), (DEP2, "pep.log")):
            self.get(host, name, directory / ("dep%s-%s" % ("1" if host == DEP1 else "2", name)))
        for name in ("pasp.log", "aasp.log", "pdp.log", "pdp-verifier.log"):
            self.get(HUCK, name, directory / name)

    def start(self, tag, policies, attribute_document=None, verifier=False, dep_arguments="", forward=False):
        """Restarts all components: PASP, AASP, PDP, optionally the verifying PDP, and the DEPs."""
        if self.log_tag is not None:
            self.collect_logs()
        self.stop_entities()
        self.stop_components()
        self.log_tag = tag
        crypto = "--authentication localhost --crypto %s" % CRYPTO[self.crypto]
        # The logs of the previous start must not be collected for this one
        self.pi(HUCK, ": > pasp.log; : > aasp.log; : > pdp.log; : > pdp-verifier.log; true")
        # Before the components start, as they check the governor of their host when they start
        self.set_governor(GOVERNOR, required=True, hosts=(DEP1, DEP2, HUCK))
        if not forward:
            self.aliases(True)
            self.set_policies(policies, tag)
            self.launch(HUCK, "pasp.jar %s --policies exp-policies.json --bind %s" % (crypto, PASP), "pasp.log")
            time.sleep(3)
            if attribute_document is not None:
                path = self.out / ("attributes-%s.json" % tag)
                path.write_text(json.dumps(attribute_document, indent=2))
                self.put(path, HUCK, "exp-attributes.json")
                self.launch(HUCK, "aasp.jar %s --provider %s --attributes exp-attributes.json" % (crypto, AASP), "aasp.log")
                time.sleep(3)
            self.launch(HUCK, "pdp.jar %s --pasp %s --bind %s" % (crypto, PASP, PDP), "pdp.log")
            if verifier:
                self.launch(HUCK, "pdp.jar %s --pasp %s --bind %s" % (crypto, PASP, VERIFIER), "pdp-verifier.log")
            time.sleep(6)
        # Before the DEPs start, so that they never capture merged packets
        self.set_receive_offload(RECEIVE_OFFLOAD, required=True)
        for host in (DEP1, DEP2):
            self.launch(host, "pep.jar -i eth0 -s eth1 --authorization %s %s %s %s"
                        % (PDP, crypto, "-f" if forward else "", dep_arguments), "pep.log")
        time.sleep(8)
        # Only now, as the workstation reaches the entities only while the DEPs run
        self.set_governor(GOVERNOR, required=True, hosts=(ACTIVE, PASSIVE))
        self.copy_tools()
        self.start_passive()
        self.log("started", tag, "| DEP 1:", self.pi(DEP1, "P=$(pgrep -x java); echo $(ps -o cls=,rtprio= -p $P) cores"
                                                          " $(taskset -cp $P | cut -d: -f2)"),
                 "| PDP:", "-" if forward else self.pi(HUCK, "grep 'policy exchange applied' pdp.log | tail -1 | cut -c17-110"))

    def copy_tools(self):
        for host in (ACTIVE, PASSIVE):
            self.pi(host, "mkdir -p rtt-estimation")
            subprocess.run("%s %s/evaluation/rtt-estimation/*.py %s/evaluation/flow-generator/FlowGenerator.py pi@%s%s:rtt-estimation/"
                           % (" ".join(SCP), REPOSITORY, REPOSITORY, NET, host), shell=True, timeout=60)
        self.put(EXPERIMENTS / "sniff.py", HUCK, "sniff.py")
        # The helper of experiment C. Its copy is repeated, as an SSH connection to a DEP failed once right after the
        # start of the DEPs, which ended the variant.
        for host in (DEP1, DEP2):
            for attempt in range(3):
                try:
                    self.put(EXPERIMENTS / "counters.py", host, "counters.py")
                    break
                except subprocess.SubprocessError as exception:
                    if attempt == 2:
                        raise
                    self.log("copy of counters.py to", host, "failed, repeated in 5 s:", repr(exception))
                    time.sleep(5)

    def start_passive(self, port=8000):
        self.pi(PASSIVE, "sudo pkill -f '[P]assiveEntity'; true")
        self.pi(PASSIVE, "cd rtt-estimation; setsid nohup %s python3 PassiveEntity.py %d > /dev/null 2>&1 < /dev/null & true" % (RT, port))
        time.sleep(1)

    def shutdown(self):
        try:
            self.stop_entities()
        finally:
            self.collect_logs()
            self.set_governor(DEFAULT_GOVERNOR, required=False)
            self.stop_components()
            self.set_receive_offload(DEFAULT_RECEIVE_OFFLOAD, required=False)
            self.aliases(False)

    def set_governor(self, governor, required, hosts=(DEP1, DEP2, ACTIVE, PASSIVE, HUCK)):
        """Sets the CPU frequency governor of all cores of the given Raspberry Pi (not persistent) and logs each change.
        If required, a host whose governor differs afterwards, e.g. as it is unreachable, aborts the configuration."""
        for host in hosts:
            state = self.pi(host, "g=/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; grep -qv '^%s$' $g &&"
                                  " { echo %s | sudo tee $g > /dev/null; echo changed $(vcgencmd measure_clock arm); };"
                                  " echo $(sort -u $g)" % (governor, governor)).splitlines()
            if state and state[0].startswith("changed"):
                self.log("governor of", host, "set to", state[-1], "|", state[0].split(" ", 1)[1])
            if required and (not state or state[-1] != governor):
                raise RuntimeError("governor of %s is %r instead of %s" % (host, state[-1] if state else None, governor))

    def set_receive_offload(self, state, required):
        """Switches the generic receive offload (GRO) of both interfaces of both DEPs on or off (not persistent) and
        logs each change. If required, an interface whose offload differs afterwards aborts the configuration."""
        for host in (DEP1, DEP2):
            for interface in ("eth0", "eth1"):
                query = r"sudo ethtool -k %s | sed -n 's/^generic-receive-offload: \([a-z]*\).*/\1/p'" % interface
                lines = self.pi(host, "s=$(%s); [ \"$s\" != %s ] &&"
                                      " { sudo ethtool -K %s gro %s; echo changed from $s; }; %s"
                                % (query, state, interface, state, query)).splitlines()
                if lines and lines[0].startswith("changed"):
                    self.log("receive offload of", host, interface, "set to", lines[-1], "|", lines[0])
                if required and (not lines or lines[-1] != state):
                    raise RuntimeError("receive offload of %s %s is %r instead of %s"
                                       % (host, interface, lines[-1] if lines else None, state))

    # -- measurements ---------------------------------------------------------------------------------------------
    def rtt(self, label, readings, pause=0.0, receive_timeout=5.0, per_exchange=0.002, port=8000):
        """Runs the RTT benchmark on the active entity and returns its result document."""
        timeout = int(readings * (pause + per_exchange) * 1.5) + 300
        self.pi(ACTIVE, "cd rtt-estimation && %s python3 ActiveEntity.py %s %d %d %s 0 %s %s > /dev/null"
                % (RT, NET + PASSIVE, port, readings, label, receive_timeout, pause), timeout)
        local = self.out / (label + ".json")
        self.get(ACTIVE, "rtt-estimation/%s.json" % label, local)
        return json.loads(local.read_text())

    def rtt_background(self, label, readings, pause):
        return subprocess.Popen(SSH + ["pi@" + NET + ACTIVE, "cd rtt-estimation && %s python3 ActiveEntity.py %s 8000 %d %s 0 5.0 %s > /dev/null"
                                       % (RT, NET + PASSIVE, readings, label, pause)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def fetch_rtt(self, label):
        local = self.out / (label + ".json")
        self.get(ACTIVE, "rtt-estimation/%s.json" % label, local)
        return json.loads(local.read_text()) if local.exists() else None

    def flows(self, first_port, count, rate, repetitions=1):
        return self.pi(ACTIVE, "cd rtt-estimation && %s python3 FlowGenerator.py %s %d %d %d %d"
                       % (RT, NET + PASSIVE, first_port, count, rate, repetitions), int(count * repetitions / rate) + 120)

    def iperf(self, label, pps, seconds, length=150):
        """One UDP load run of iperf3 at a fixed rate; returns (lost, packets)."""
        self.pi(PASSIVE, "sudo pkill -x iperf3; setsid nohup %s iperf3 --server --interval 1 > iperf-server.log 2>&1 < /dev/null & true" % RT)
        time.sleep(1)
        bits = pps * length * 8
        # iperf3 appends to an existing log file, which would leave two documents in it, so the file of an earlier run
        # of the same label is removed first
        self.pi(ACTIVE, "mkdir -p iperf; sudo rm -f iperf/%s.json" % label)
        self.pi(ACTIVE, "mkdir -p iperf; %s iperf3 -c %s -u -l %d -b %d -t %d -i 1 --pacing-timer 100 --get-server-output --json"
                        " --logfile iperf/%s.json > /dev/null 2>&1; true" % (RT, NET + PASSIVE, length, bits, seconds, label), seconds + 90)
        local = self.out / "iperf" / (label + ".json")
        local.parent.mkdir(exist_ok=True)
        self.get(ACTIVE, "iperf/%s.json" % label, local)
        try:
            total = json.loads(local.read_text())["end"]["sum"]
            return total["lost_packets"], total["packets"]
        except (OSError, ValueError, KeyError):
            return None, None

    def sniff_start(self, label, seconds):
        self.pi(HUCK, "setsid nohup sudo python3 sniff.py eth0 %d sniff-%s.txt > /dev/null 2>&1 < /dev/null & true" % (seconds, label))
        time.sleep(1)

    def sniff_stop(self, label):
        self.pi(HUCK, "sudo pkill -f '[s]niff.py'; true")
        time.sleep(1)
        local = self.out / "captures" / ("sniff-%s.txt" % label)
        local.parent.mkdir(exist_ok=True)
        self.get(HUCK, "sniff-%s.txt" % label, local)
        return local

    @staticmethod
    def service_times(capture):
        """Service times in microseconds of the PDP and the verifying PDP, from the receipt of a request of a DEP at
        the network interface of huckleberry to the transmission of the next message to that DEP."""
        rows = []
        if not pathlib.Path(capture).exists():
            return [], []
        for line in pathlib.Path(capture).read_text().splitlines():
            t, direction, source, destination, _, destination_port, _ = line.split()
            rows.append((float(t), direction, source, destination, int(destination_port)))
        times = {PDP: [], VERIFIER: []}
        for index, (t, direction, source, destination, port) in enumerate(rows):
            if direction != "in" or port != 10000 or destination not in times or source not in (NET + DEP1, NET + DEP2):
                continue
            for later in rows[index + 1:]:
                if later[0] - t > 0.05:
                    break
                if later[1] == "out" and later[2] == destination and later[3] == source:
                    times[destination].append(round((later[0] - t) * 1e6))
                    break
        return times[PDP], times[VERIFIER]

    def count_log(self, host, logfile, pattern, begin, end):
        text = self.pi(host, "cat %s" % logfile, 120)
        return sum(1 for line in text.splitlines()
                   if re.match(r"^[0-9.]+ ", line) and pattern in line and begin <= float(line.split()[0]) <= end)

    # -- CPU state ------------------------------------------------------------------------------------------------
    def cpu_sampler_start(self, period=5):
        """Samples clock, temperature, and throttling of all Raspberry Pi on core 0, i.e. off the measured cores. The
        sampler is stopped by its process ID, as a pattern would also match the remote shell that stops it."""
        for host in (DEP1, DEP2, ACTIVE, PASSIVE, HUCK):
            self.pi(host, "test -f cpu-sampler.pid && kill $(cat cpu-sampler.pid) 2>/dev/null;"
                          " setsid nohup taskset -c 0 bash -c 'while true; do"
                          " echo $(date +%%s.%%N) $(vcgencmd measure_clock arm) $(vcgencmd measure_temp) $(vcgencmd get_throttled);"
                          " sleep %d; done' > cpu-state.log 2>&1 < /dev/null & echo $! > cpu-sampler.pid; true" % period)

    def cpu_sampler_stop(self, label):
        """Stops the sampler and stores its log as cpu/<label>-<host>.log, so that each configuration keeps its own."""
        directory = self.out / "cpu"
        directory.mkdir(exist_ok=True)
        for host in (DEP1, DEP2, ACTIVE, PASSIVE, HUCK):
            self.pi(host, "test -f cpu-sampler.pid && kill $(cat cpu-sampler.pid) 2>/dev/null; rm -f cpu-sampler.pid; true")
            self.get(host, "cpu-state.log", directory / ("%s-%s.log" % (label, host)))

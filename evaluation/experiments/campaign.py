"""Runs the measurement campaign of the second revision: experiments D, B, A, and C, in this order.

Creates evaluation/results/<YYYY-MM-DD_HH-MM>/ with one subdirectory per experiment, deploys the jars, and records the
environment (Git revision and changes, jar checksums, host state). Each experiment runs in a process of its own with a
timeout, so that a failing or hanging experiment does not prevent the following ones; the testbed is cleaned up after
each of them. Run from the workstation with the testbed attached (address 192.168.0.100).

Usage: python3 campaign.py [--dry] [--only=D,B,A,C] [--out=<directory>]
"""
import datetime
import pathlib
import subprocess
import sys
import time

from testbed import Testbed, REPOSITORY, EXPERIMENTS, NET, DEP1, DEP2, HUCK, ACTIVE, PASSIVE, GOVERNOR

# Experiment, script, timeout in seconds of a full and of a dry run
EXPERIMENTS_ORDER = [("D", "exp_d.py", 3 * 3600, 1800), ("B", "exp_b.py", 2 * 3600, 1800),
                     ("A", "exp_a.py", 5 * 3600, 2400), ("C", "exp_c.py", 5 * 3600, 3600)]
JARS = [("pep", (DEP1, DEP2)), ("pdp", (HUCK,)), ("pasp", (HUCK,)), ("aasp", (HUCK,))]


def main():
    dry = "--dry" in sys.argv
    only = None
    out = None
    for argument in sys.argv[1:]:
        if argument.startswith("--only="):
            only = argument.split("=", 1)[1].split(",")
        if argument.startswith("--out="):
            out = pathlib.Path(argument.split("=", 1)[1])
    stamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    out = out or (REPOSITORY / "evaluation" / "results" / (stamp + ("-dry" if dry else "")))
    out.mkdir(parents=True, exist_ok=True)
    tb = Testbed(out)
    tb.log("=== campaign", stamp, "dry" if dry else "full", "->", out)

    # Pre-flight: the hosts with a fixed address are reachable, nothing else uses them
    for host in (DEP1, DEP2, HUCK):
        state = tb.pi(host, "echo up; pgrep -c java; systemctl is-active authority.service 2>/dev/null; df -h ~ | tail -1 | awk '{print $4}'")
        tb.log("host", host, ":", state.replace("\n", " "))
        if not state.startswith("up"):
            tb.log("!!! host", host, "unreachable, campaign aborted")
            return
    tb.stop_entities()
    tb.stop_components()

    # Environment and deployment
    environment = out / "environment.txt"
    with open(environment, "w") as file:
        for command in (["git", "log", "-1", "--format=%H %s"], ["git", "status", "--short"], ["git", "diff", "--stat"]):
            file.write("$ %s\n%s\n" % (" ".join(command), subprocess.run(command, cwd=REPOSITORY, capture_output=True, text=True).stdout))
        file.write("CPU frequency governor of all Raspberry Pi during the measurements: %s\n" % GOVERNOR)
        for jar, hosts in JARS:
            local = REPOSITORY / jar / "build" / "libs" / ("%s.jar" % jar)
            checksum = subprocess.run(["md5sum", str(local)], capture_output=True, text=True).stdout.split()[0]
            for host in hosts:
                tb.put(local, host, "%s.jar" % jar)
                remote = tb.pi(host, "md5sum %s.jar" % jar).split()[0]
                file.write("%s.jar %s on %s%s: %s\n" % (jar, checksum, NET, host, "deployed" if remote == checksum else "MISMATCH " + remote))
    subprocess.run(["git", "diff"], cwd=REPOSITORY, stdout=open(out / "environment.diff", "w"))
    tb.log("environment recorded in", environment.name)

    for name, script, timeout, dry_timeout in EXPERIMENTS_ORDER:
        if only is not None and name not in only:
            continue
        directory = out / name
        directory.mkdir(exist_ok=True)
        tb.log("=== experiment", name, "started")
        begin = time.time()
        with open(directory / "console.log", "w") as console:
            process = subprocess.Popen([sys.executable, "-u", str(EXPERIMENTS / script), str(directory)] + (["--dry"] if dry else []),
                                       cwd=EXPERIMENTS, stdout=console, stderr=subprocess.STDOUT)
            try:
                process.wait(timeout=dry_timeout if dry else timeout)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    process.kill()
                tb.log("!!! experiment", name, "exceeded its timeout and was stopped")
                cleanup = Testbed(directory)
                cleanup.log_tag = "after-timeout"
                cleanup.shutdown()
        tb.log("=== experiment", name, "finished after %.1f min, exit code %s" % ((time.time() - begin) / 60, process.returncode))
    tb.stop_entities()
    tb.stop_components()
    tb.aliases(False)
    tb.log("=== campaign done")


if __name__ == "__main__":
    main()

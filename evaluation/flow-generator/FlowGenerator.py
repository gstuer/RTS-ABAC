"""Generates data frame flows for the RTS-ABAC experiments.

Sends one UDP datagram to each destination port of a range, at a given rate. As a DEP requests access once per flow,
each port yields one access request and one cached access decision per direction it governs. This installs the
decisions of other flows at the DEPs before a latency estimation, e.g. to measure the enforcement overhead of a DEP
holding the decisions of n flows.

Usage: python3 FlowGenerator.py <destination> <first port> <count> <rate per second> [repetitions]
"""
import socket
import sys
import time


def generate_flows(destination, first_port, count, rate, repetitions=1):
    period = 1.0 / rate
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        start = time.monotonic()
        sent = 0
        for repetition in range(repetitions):
            for port in range(first_port, first_port + count):
                # Pace the datagrams against the start time, so that a delayed send does not shift the following ones
                delay = start + sent * period - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                sender.sendto(b"flow %d %d" % (port, repetition), (destination, port))
                sent += 1
        return sent, time.monotonic() - start


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        sys.exit(2)
    sent, duration = generate_flows(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]),
                                    int(sys.argv[5]) if len(sys.argv) == 6 else 1)
    print("Sent %d datagrams to %d ports of %s in %.1f s." % (sent, int(sys.argv[3]), sys.argv[1], duration))

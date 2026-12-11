"""Counters of a DEP during an iperf3 run of experiment C, read only on request, so that the host is not woken up in
between.

At its start, the helper prints a snapshot tagged "pre". With --load <interface>, it then waits in a blocking receive
for the first datagram of the load (UDP to port 5201) at that interface and prints "LOAD <time>". Each line on
standard input is a request:
  <tag>                                   a snapshot: "T <time> <tag>", the CPU times (/proc/stat), the UDP counters
                                          (/proc/net/snmp), and the interface counters of eth0 and eth1 (/proc/net/dev)
  lengths <frames> <interface> <address>,...
                                          the frames, IP packets, and bytes (with the Ethernet header, without the frame
                                          check sequence) of whole frames sent at the interface as UDP to the
                                          addresses: "LENGTHS <frames> <packets> <bytes>"; a frame consists of an IP
                                          packet with fragment offset 0 and the fragments that follow it
The helper ends at the end of its standard input.

Usage: python3 counters.py [--load <interface>]
"""
import socket
import struct
import sys
import threading
import time

ETH_P_ALL, IPERF_PORT = 0x0003, 5201
# The load and the frame lengths are recorded by threads of their own, whose output must not end up within a snapshot
OUTPUT = threading.Lock()


def output(text):
    with OUTPUT:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


def snapshot(tag):
    lines = ["T %.6f %s" % (time.time(), tag)]
    with open("/proc/stat") as file:
        lines += [line.rstrip() for line in file if line.startswith("cpu")]
    with open("/proc/net/snmp") as file:
        lines += [line.rstrip() for line in file if line.startswith("Udp:")]
    with open("/proc/net/dev") as file:
        lines += [line.rstrip() for line in file if line.strip().startswith(("eth0:", "eth1:"))]
    output("\n".join(lines))


def packet_socket(interface):
    """A socket that receives all frames sent and received at the interface, with their Ethernet header. Only a socket
    of all protocols receives the frames sent by the host."""
    sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sniffer.bind((interface, 0))
    return sniffer


def udp(frame):
    """Whether a frame is an IPv4 packet of UDP."""
    return len(frame) >= 42 and frame[12:14] == b"\x08\x00" and frame[23] == 17


def first_fragment(frame):
    return struct.unpack("!H", frame[20:22])[0] & 0x1FFF == 0


def wait_for_load(interface):
    with packet_socket(interface) as sniffer:
        while True:
            frame, address = sniffer.recvfrom(128)
            if address[2] == socket.PACKET_OUTGOING or not udp(frame) or not first_fragment(frame):
                continue
            header = (frame[14] & 0x0F) * 4
            if struct.unpack("!H", frame[16 + header:18 + header])[0] == IPERF_PORT:
                break
    output("LOAD %.6f" % time.time())


def lengths(count, interface, addresses):
    wanted = {socket.inet_aton(address) for address in addresses}
    frames = packets = size = 0
    with packet_socket(interface) as sniffer:
        # The load may end before enough frames were seen
        sniffer.settimeout(5)
        while True:
            try:
                frame, address = sniffer.recvfrom(65535)
            except socket.timeout:
                break
            if address[2] != socket.PACKET_OUTGOING or not udp(frame) or frame[30:34] not in wanted:
                continue
            if first_fragment(frame):
                if frames == count:
                    break
                frames += 1
            # Fragments before the first whole frame are left out
            if frames:
                packets += 1
                size += len(frame)
    output("LENGTHS %d %d %d" % (frames, packets, size))


def main():
    snapshot("pre")
    if "--load" in sys.argv:
        # Daemon, so that the helper ends at the end of its input also if the load never came
        threading.Thread(target=wait_for_load, args=(sys.argv[sys.argv.index("--load") + 1],), daemon=True).start()
    # The lengths are recorded by a thread of their own, so that the snapshots are taken in time meanwhile
    recordings = []
    for line in sys.stdin:
        request = line.split()
        if not request:
            continue
        if request[0] == "lengths":
            recordings.append(threading.Thread(target=lengths, args=(int(request[1]), request[2],
                                                                      request[3].split(","))))
            recordings[-1].start()
        else:
            snapshot(request[0])
    for recording in recordings:
        recording.join(timeout=30)


if __name__ == "__main__":
    main()

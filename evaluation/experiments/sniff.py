"""Records UDP packets of the RTS-ABAC experiments on one interface with kernel timestamps.

Usage: sudo python3 sniff.py <interface> <seconds> <output file>
Each output line: timestamp, direction (in/out), source address, destination address, source port, destination port, length.
"""
import socket, struct, sys, time

PORTS = {8000, 10000, 10001, 10002}
SO_TIMESTAMPNS = 35


def main(interface, seconds, path):
    sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    sniffer.bind((interface, 0))
    sniffer.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
    sniffer.settimeout(0.5)
    end = time.time() + seconds
    # Line-buffered, so that a sniffer stopped by a signal loses no record
    with open(path, "w", buffering=1) as out:
        while time.time() < end:
            try:
                data, ancillary, _, address = sniffer.recvmsg(2048, 64)
            except socket.timeout:
                continue
            stamp = None
            for level, kind, value in ancillary:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                    seconds_part, nanos = struct.unpack("qq", value[:16])
                    stamp = seconds_part + nanos / 1e9
            if stamp is None or len(data) < 42 or data[12:14] != b"\x08\x00" or data[23] != 17:
                continue
            header = (data[14] & 0x0F) * 4
            source_port, destination_port = struct.unpack("!HH", data[14 + header:18 + header])
            if source_port not in PORTS and destination_port not in PORTS:
                continue
            direction = "out" if address[2] == socket.PACKET_OUTGOING else "in"
            out.write("%.6f %s %s %s %d %d %d\n" % (stamp, direction, socket.inet_ntoa(data[26:30]),
                                                    socket.inet_ntoa(data[30:34]), source_port, destination_port, len(data)))


if __name__ == "__main__":
    main(sys.argv[1], float(sys.argv[2]), sys.argv[3])

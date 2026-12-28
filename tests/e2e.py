#!/usr/bin/env python3
"""End-to-end tests: the real binary, on the real kernel, with crafted packets.

    sudo python3 tests/e2e.py target/release/rsmontraff

Every test runs in its own pair of network namespaces joined by a veth, so the
interfaces of the host are not touched. Needs root, Python 3.12+, ip and tc.
"""

import contextlib
import gzip
import http.client
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
import unittest

BINARY = os.path.abspath(sys.argv.pop(1)) if len(sys.argv) > 1 else ""
PORT = 18473
IFACE = "mon0"

USER4, PEER4, INTERNAL4 = "10.9.0.5", "198.51.100.7", "10.200.0.9"
USER6, PEER6, INTERNAL6 = "2001:db8:9::5", "2001:db8:ffff::7", "2001:db8:200::9"
SETTINGS = {
    "MONITOR_INTERFACE": IFACE,
    "MONITOR_SUBNETS": "10.9.0.0/16,2001:db8:9::/48",
    "EXCLUDE_SUBNETS": "10.200.0.0/16,2001:db8:200::/48",
    "EXPORTER_BIND_ADDR": "127.0.0.1",
    "EXPORTER_PORT": str(PORT),
}


def sh(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True).stdout


@contextlib.contextmanager
def netns(name):
    """Sockets opened inside the block belong to the namespace."""
    with open("/proc/self/ns/net") as old, open(f"/run/netns/{name}") as new:
        os.setns(new.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(old.fileno(), os.CLONE_NEWNET)


# --- Packets ---------------------------------------------------------------

def ipv4(src, dst, payload, proto=17, options=b"", ihl=None):
    ihl = 5 + len(options) // 4 if ihl is None else ihl
    return struct.pack(
        "!BBHHHBBH4s4s", 0x40 | ihl, 0, 20 + len(options) + len(payload), 0, 0, 64,
        proto, 0, socket.inet_aton(src), socket.inet_aton(dst)) + options + payload


def ipv6(src, dst, payload, proto=17):
    return struct.pack(
        "!IHBB16s16s", 6 << 28, len(payload), proto, 64,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst)) + payload


def udp(size):
    return struct.pack("!HHHH", 1111, 2222, 8 + size, 0) + bytes(size)


def tcp(size, options=b""):
    return struct.pack("!HHIIBBHHH", 1111, 2222, 1, 1, (5 + len(options) // 4) << 4,
                       0x10, 1000, 0, 0) + options + bytes(size)


def ether(ethertype, payload, tags=()):
    head = b"\x02\0\0\0\0\x01" + b"\x02\0\0\0\0\x02"
    for tpid, vid in tags:
        head += struct.pack("!HH", tpid, vid)
    return head + struct.pack("!H", ethertype) + payload


class Rig:
    """Namespace `mon` runs the exporter on mon0; `peer` holds the other end."""
    count = 0

    def __init__(self):
        Rig.count += 1
        base = f"rsmt-{os.getpid()}-{Rig.count}"
        self.mon, self.peer = f"{base}-mon", f"{base}-peer"
        self.process = None
        for ns in (self.mon, self.peer):
            sh("ip", "netns", "add", ns)
            # No neighbour discovery: only our own packets cross the link.
            for scope in ("all", "default"):
                sh("ip", "netns", "exec", ns, "sysctl", "-qw",
                   f"net.ipv6.conf.{scope}.disable_ipv6=1")
        sh("ip", "-n", self.mon, "link", "add", IFACE, "type", "veth",
           "peer", "name", "peer0", "netns", self.peer)
        sh("ip", "-n", self.mon, "link", "set", "lo", "up")
        sh("ip", "-n", self.mon, "link", "set", IFACE, "up")
        sh("ip", "-n", self.peer, "link", "set", "peer0", "up")

    def close(self):
        if self.process and self.process.poll() is None:
            self.stop(signal.SIGKILL)
        for ns in (self.mon, self.peer):
            sh("ip", "netns", "del", ns, check=False)

    def start(self, binary=None, **settings):
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", self.mon, binary or BINARY],
            env={**os.environ, **SETTINGS, **settings},
            stderr=subprocess.PIPE, text=True)
        # Printed once both filters are attached.
        lines = []
        for line in self.process.stderr:
            lines.append(line)
            if "Serving http" in line:
                return self.process
        self.process.wait()
        raise AssertionError("exited: " + "".join(lines))

    def stop(self, sig=signal.SIGTERM):
        self.process.send_signal(sig)
        _, err = self.process.communicate(timeout=10)
        return self.process.returncode, err

    def filters(self, direction):
        """Handles of the filters on the monitored interface."""
        out = sh("tc", "-n", self.mon, "filter", "show", "dev", IFACE, direction, check=False)
        return re.findall(r"handle (0x[0-9a-f]+)", out)

    def program_ids(self):
        out = sh("tc", "-n", self.mon, "filter", "show", "dev", IFACE, "ingress")
        return set(re.findall(r" id (\d+)", out))

    def request(self, method="GET", path="/metrics", port=PORT, headers={}):
        with netns(self.mon):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.connect()
        conn.request(method, path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        conn.close()
        return response, body

    def scrape(self, port=PORT):
        response, body = self.request(port=port)
        assert response.status == 200, response.status
        return body.decode()

    def traffic(self, port=PORT):
        """{ip: (rx, tx)} since the previous scrape."""
        result = {}
        for direction, ip, value in re.findall(
                r'^traffic_bytes{direction="(\w+)",interface="mon0",ip="([^"]+)"} (\S+)$',
                self.scrape(port), re.M):
            result.setdefault(ip, {})[direction] = int(float(value))
        return {ip: (v["rx"], v["tx"]) for ip, v in result.items()}

    def send(self, frames, direction="rx", gso=None):
        """rx frames enter mon0 from the peer; tx frames leave through mon0.

        gso=(type, gso_size, header length, checksum offset) sends one large
        packet, the way a VM does.
        """
        ns, dev = (self.peer, "peer0") if direction == "rx" else (self.mon, IFACE)
        with netns(ns):
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        with sock:
            sock.bind((dev, 0))
            if gso:
                gso_type, size, header, csum = gso
                sock.setsockopt(263, 15, 1)  # SOL_PACKET, PACKET_VNET_HDR
                l4 = header - (20 if gso_type != 5 else 8)
                frames = [struct.pack("=BBHHHH", 1, gso_type, header, size, l4, csum) + f
                          for f in frames]
            for frame in frames:
                sock.send(frame)
        time.sleep(0.05)


class RigTest(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.addCleanup(self.rig.close)


class Accounting(RigTest):
    def setUp(self):
        super().setUp()
        self.rig.start()

    def check(self, frames, expected, direction="rx", **kwargs):
        self.rig.send(frames, direction, **kwargs)
        self.assertEqual(self.rig.traffic(), expected)

    def test_both_families_and_directions(self):
        f4 = ether(0x0800, ipv4(PEER4, USER4, udp(100)))
        f6 = ether(0x86DD, ipv6(PEER6, USER6, udp(100)))
        self.check([f4] * 3 + [f6] * 2, {USER4: (3 * len(f4), 0), USER6: (2 * len(f6), 0)})
        f4 = ether(0x0800, ipv4(USER4, PEER4, udp(333)))
        f6 = ether(0x86DD, ipv6(USER6, PEER6, udp(444)))
        self.check([f4, f6], {USER4: (0, len(f4)), USER6: (0, len(f6))}, "tx")
        # Everything was consumed by the previous scrape.
        self.assertEqual(self.rig.traffic(), {})

    def test_direction_decides_who_is_the_user(self):
        # A monitored *source* on ingress is only the peer.
        self.check([ether(0x0800, ipv4(USER4, PEER4, udp(10)))], {})
        self.check([ether(0x0800, ipv4(PEER4, USER4, udp(10)))], {}, "tx")

    def test_excluded_and_unmonitored(self):
        frames = [
            ether(0x0800, ipv4(INTERNAL4, USER4, udp(10))),
            ether(0x86DD, ipv6(INTERNAL6, USER6, udp(10))),
            ether(0x0800, ipv4(PEER4, "10.10.0.5", udp(10))),
            ether(0x86DD, ipv6(PEER6, "2001:db8:a::5", udp(10))),
        ]
        self.check(frames, {})

    def test_vlan_tags_in_the_packet(self):
        ip = ipv4(USER4, PEER4, udp(100))
        one = ether(0x0800, ip, [(0x8100, 5)])
        two = ether(0x0800, ip, [(0x88A8, 5), (0x8100, 6)])
        three = ether(0x0800, ip, [(0x8100, 5), (0x8100, 6), (0x8100, 7)])
        v6 = ether(0x86DD, ipv6(USER6, PEER6, udp(9)), [(0x88A8, 5), (0x8100, 6)])
        self.check([one, two, three, v6],
                   {USER4: (0, len(one) + len(two)), USER6: (0, len(v6))}, "tx")

    def test_vlan_tags_on_ingress(self):
        # The kernel takes the outer tag out of the packet before TC sees it.
        two = ether(0x0800, ipv4(PEER4, USER4, udp(100)), [(0x88A8, 5), (0x8100, 6)])
        self.check([two], {USER4: (len(two) - 4, 0)})

    def test_malformed_and_other_packets_are_ignored(self):
        good = ether(0x0800, ipv4(PEER4, USER4, udp(20)))
        frames = [
            ether(0x0806, bytes(28)),                               # ARP
            ether(0x0800, ipv4(PEER4, USER4, udp(20))[:19]),        # cut IPv4 header
            ether(0x86DD, ipv6(PEER6, USER6, udp(20))[:39]),        # cut IPv6 header
            ether(0x0800, ipv4(PEER4, USER4, udp(20), ihl=4)),      # bad header length
            ether(0x0800, b""),
            good,
        ]
        self.check(frames, {USER4: (len(good), 0)})

    def test_gso_counts_the_headers_of_every_segment(self):
        def case(ethertype, ip, l4_header, gso_type, csum, user, segments, tags=()):
            frame = ether(ethertype, ip, tags)
            payload = segments[0]
            header = len(frame) - payload
            expected = len(frame) + (segments[1] - 1) * header
            self.check([frame], {user: (0, expected)}, "tx",
                       gso=(gso_type, 1000, header, csum))

        # TCP over IPv4 and IPv6; 5000 bytes are 5 segments and 5001 are 6.
        case(0x0800, ipv4(USER4, PEER4, tcp(5000), 6), 20, 1, 16, USER4, (5000, 5))
        case(0x0800, ipv4(USER4, PEER4, tcp(5001), 6), 20, 1, 16, USER4, (5001, 6))
        case(0x86DD, ipv6(USER6, PEER6, tcp(5001), 6), 20, 4, 16, USER6, (5001, 6))
        # UDP segmentation offload.
        case(0x0800, ipv4(USER4, PEER4, udp(5001)), 8, 5, 6, USER4, (5001, 6))

    def test_bulk(self):
        # More users than one read of the map returns at once.
        frames, expected = [], {}
        for i in range(3000):
            ip = f"10.9.{i // 250}.{i % 250}"
            frames.append(ether(0x0800, ipv4(PEER4, ip, udp(i % 1000))))
            expected[ip] = (len(frames[-1]), 0)
        self.check(frames, expected)


class Lifecycle(RigTest):
    FRAME = ether(0x0800, ipv4(PEER4, USER4, udp(100)))

    def test_clean_exit_leaves_other_filters_alone(self):
        sh("tc", "-n", self.rig.mon, "qdisc", "add", "dev", IFACE, "clsact")
        sh("tc", "-n", self.rig.mon, "filter", "add", "dev", IFACE, "ingress",
           "prio", "7", "handle", "0x99", "protocol", "all", "matchall", "action", "ok")
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.rig.start()
            self.assertEqual(self.rig.filters("ingress"), ["0x726d", "0x99"])
            code, _ = self.rig.stop(sig)
            self.assertEqual(code, 0)
            self.assertEqual(self.rig.filters("ingress"), ["0x99"])
            self.assertEqual(self.rig.filters("egress"), [])
            self.assertIn("clsact", sh("tc", "-n", self.rig.mon, "qdisc", "show", "dev", IFACE))

    def test_restart_after_a_crash_replaces_the_filters(self):
        self.rig.start()
        self.rig.stop(signal.SIGKILL)
        self.assertEqual(self.rig.filters("ingress"), ["0x726d"])
        old = self.rig.program_ids()
        self.rig.start()
        self.assertTrue(old.isdisjoint(self.rig.program_ids()))
        self.assertEqual(self.rig.filters("ingress"), ["0x726d"])
        self.assertEqual(self.rig.filters("egress"), ["0x726d"])
        self.rig.send([self.FRAME])
        self.assertEqual(self.rig.traffic(), {USER4: (len(self.FRAME), 0)})
        self.assertEqual(self.rig.stop()[0], 0)
        self.assertEqual(self.rig.filters("ingress"), [])

    def test_later_filters_still_run(self):
        self.rig.start()
        sh("tc", "-n", self.rig.mon, "filter", "add", "dev", IFACE, "ingress",
           "prio", "7", "protocol", "all", "matchall", "action", "drop")
        self.rig.send([self.FRAME] * 4)
        out = sh("tc", "-s", "-n", self.rig.mon, "filter", "show", "dev", IFACE, "ingress")
        self.assertRegex(out, r"Sent \d+ bytes 4 pkt")

    def test_full_map_is_reported(self):
        self.rig.start(MAX_IPS="1")
        frames = [ether(0x0800, ipv4(PEER4, f"10.9.1.{i}", udp(1))) for i in range(200)]
        self.rig.send(frames)
        text = self.rig.scrape()
        counted = len(re.findall('direction="rx"', text))
        dropped = int(re.search(r"^traffic_map_full_packets_total (\d+)$", text, re.M)[1])
        self.assertGreater(dropped, 0)
        self.assertEqual(counted + dropped, 200)
        self.assertIn(f"{dropped} packets were not counted", self.rig.stop()[1])

    def test_idle_addresses_are_removed_and_can_return(self):
        self.rig.start(MAX_IPS="1")
        self.rig.send([self.FRAME])
        self.assertEqual(self.rig.traffic(), {USER4: (len(self.FRAME), 0)})
        for _ in range(10):
            self.assertEqual(self.rig.traffic(), {})
        self.rig.send([self.FRAME])
        self.assertEqual(self.rig.traffic(), {USER4: (len(self.FRAME), 0)})

    def test_http(self):
        self.rig.start()
        self.rig.send([self.FRAME])
        # None of these may consume the data.
        self.assertEqual(self.rig.request(path="/")[0].status, 404)
        self.assertEqual(self.rig.request("HEAD")[0].status, 405)
        self.assertEqual(self.rig.request("POST")[0].status, 405)
        response, body = self.rig.request(headers={"Accept-Encoding": "gzip"})
        self.assertEqual(response.headers["Content-Encoding"], "gzip")
        self.assertTrue(response.headers["Content-Type"].startswith("text/plain; version=0.0.4"))
        self.assertIn(f'ip="{USER4}"}} {len(self.FRAME)}\n', gzip.decompress(body).decode())

    def test_window(self):
        self.rig.start()
        self.rig.scrape()
        time.sleep(0.5)
        window = re.search(r'^traffic_window_seconds{interface="mon0"} (\S+)$',
                           self.rig.scrape(), re.M)
        self.assertAlmostEqual(float(window[1]), 0.5, delta=0.2)

    def test_errors_leave_nothing_behind(self):
        for settings, message in [
            ({"MONITOR_SUBNETS": "10.0.0.0/99"}, "MONITOR_SUBNETS"),
            ({"MONITOR_SUBNETS": ""}, "MONITOR_SUBNETS is empty"),
            ({"MAX_IPS": "0"}, "MAX_IPS"),
            ({"MONITOR_INTERFACE": "missing0"}, "missing0"),
            ({"EXPORTER_BIND_ADDR": "203.0.113.1"}, "unable to bind"),
        ]:
            with self.assertRaisesRegex(AssertionError, message):
                self.rig.start(**settings)
            self.assertEqual(self.rig.process.returncode, 1)
            self.rig.process.stderr.close()
        self.assertEqual(self.rig.filters("ingress"), [])

    def test_runs_with_only_three_capabilities(self):
        # The same privileges as in docker-compose.yml.
        caps = "+bpf,+net_admin,+perfmon"
        wrapper = f"/tmp/rsmt-caps-{os.getpid()}"
        with open(wrapper, "w") as f:
            f.write(f"#!/bin/sh\nexec setpriv --bounding-set=-all,{caps} "
                    f"--inh-caps=-all,{caps} --no-new-privs {BINARY}\n")
        os.chmod(wrapper, 0o755)
        self.addCleanup(os.unlink, wrapper)
        self.rig.start(binary=wrapper)
        self.rig.send([self.FRAME])
        self.assertEqual(self.rig.traffic(), {USER4: (len(self.FRAME), 0)})


if __name__ == "__main__":
    if not BINARY or os.geteuid() != 0:
        sys.exit(__doc__)
    unittest.main()

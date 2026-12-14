import os
import socket
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import port_scanner as ps


class TestParsePorts(unittest.TestCase):
    def test_mixed(self):
        self.assertEqual(ps.parse_ports("22, 80,100-102"), [22, 80, 100, 101, 102])

    def test_reversed_range(self):
        self.assertEqual(ps.parse_ports("5-3"), [3, 4, 5])

    def test_out_of_range(self):
        for bad in ["0", "70000", "1-70000"]:
            with self.assertRaises(ValueError):
                ps.parse_ports(bad)

    def test_not_a_number_gives_friendly_message(self):
        with self.assertRaisesRegex(ValueError, "Invalid port value"):
            ps.parse_ports("abc")


class TestScanPort(unittest.TestCase):
    def setUp(self):
        # A real listening socket on a random free port on this machine.
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.port = self.server.getsockname()[1]

    def tearDown(self):
        self.server.close()

    def test_detects_open_port(self):
        self.assertEqual(ps.scan_port("127.0.0.1", self.port, 1, False)[1], "open")

    def test_detects_closed_port(self):
        self.server.close()
        self.assertEqual(ps.scan_port("127.0.0.1", self.port, 1, False)[1], "closed")

    def test_grabs_banner(self):
        def serve():
            conn, _ = self.server.accept()
            conn.sendall(b"SSH-2.0-TestServer\r\n")
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        port, status, info = ps.scan_port("127.0.0.1", self.port, 1, True)
        self.assertEqual((status, info), ("open", "SSH-2.0-TestServer"))

    def test_socket_errors_are_reported_not_raised(self):
        with mock.patch("socket.socket", side_effect=OSError(24, "Too many open files")):
            port, status, info = ps.scan_port("127.0.0.1", 80, 1, False)
        self.assertEqual(status, "error")
        self.assertIn("Too many open files", info)


class TestArguments(unittest.TestCase):
    def test_rejects_zero_or_negative(self):
        import argparse
        for func, bad in [(ps.positive_int, "0"), (ps.positive_int, "-5"),
                          (ps.positive_float, "0"), (ps.positive_float, "-1")]:
            with self.assertRaises(argparse.ArgumentTypeError):
                func(bad)


if __name__ == "__main__":
    unittest.main()

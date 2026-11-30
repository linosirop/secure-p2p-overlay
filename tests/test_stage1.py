import io
import random
import socket
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from overlay.node import ping, reply_to_pings
from overlay.protocol import (
    HEADER, MAX_FRAME_PAYLOAD, PING, PONG, RESPONSE, Frame, ProtocolError,
    encode_payload, read_frame,
)
from overlay.transport import ConnectionHandler, TCPServer

VERSION = 1
LIMIT = MAX_FRAME_PAYLOAD
ID = bytes(range(16))
CONFIG = {"version": VERSION, "max_frame_payload": LIMIT,
          "host": "127.0.0.1", "port": 0, "timeout_seconds": 2}


class ProtocolTests(unittest.TestCase):
    def test_header_layout(self):
        data = Frame(PING, ID, b"abc", 0x0102).encode(VERSION, LIMIT)
        self.assertEqual(data, b"\x01\x01\x01\x02" + ID + b"\x00\x00\x00\x03abc")
        self.assertEqual(read_frame(io.BytesIO(data), VERSION, LIMIT),
                         Frame(PING, ID, b"abc", 0x0102))

    def test_randomly_split_stream_of_100_frames(self):
        frames = [Frame(PING, index.to_bytes(16, "big"), encode_payload(str(index)))
                  for index in range(100)]
        wire = b"".join(frame.encode(VERSION, LIMIT) for frame in frames)
        rng = random.Random(42)
        sender, receiver = socket.socketpair()
        with sender, receiver:
            receiver.settimeout(2)

            def send_chunks():
                offset = 0
                while offset < len(wire):
                    end = offset + rng.randint(1, 61)
                    sender.sendall(wire[offset:end])
                    offset = end
                sender.shutdown(socket.SHUT_WR)

            thread = threading.Thread(target=send_chunks)
            thread.start()
            try:
                with receiver.makefile("rb", buffering=17) as stream:
                    self.assertEqual([read_frame(stream, VERSION, LIMIT)
                                      for _ in frames], frames)
                    self.assertIsNone(read_frame(stream, VERSION, LIMIT))
            finally:
                thread.join(2)

    def test_excessive_length_does_not_read_payload(self):
        class HeaderOnly(io.BytesIO):
            def read(self, size):
                if self.tell():
                    raise AssertionError("attempt to read rejected payload")
                return super().read(size)

        header = HEADER.pack(VERSION, PING, 0, ID, LIMIT + 1)
        with self.assertRaisesRegex(ProtocolError, "exceeds limit"):
            read_frame(HeaderOnly(header), VERSION, LIMIT)

    def test_response_with_wrong_id_is_rejected(self):
        reply = Frame(PONG, ID, encode_payload("sample"), RESPONSE)
        with patch("overlay.node.socket.create_connection") as connect:
            connection = connect.return_value.__enter__.return_value
            connection.makefile.return_value = io.BytesIO(reply.encode(VERSION, LIMIT))
            with patch("overlay.node.uuid.uuid4", return_value=SimpleNamespace(bytes=b"x" * 16)):
                with self.assertRaisesRegex(ProtocolError, "request_id mismatch"):
                    ping(CONFIG, 12345, "sample")


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.server = TCPServer(("127.0.0.1", 0), 0.2, 1, ConnectionHandler)
        self.server.exchange = lambda reader, writer: reply_to_pings(reader, writer, CONFIG)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.addCleanup(self.close_server)

    def close_server(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def connect(self):
        return socket.create_connection(self.server.server_address, timeout=2)

    def test_bad_connections_do_not_stop_server(self):
        payload = encode_payload("ok")
        valid = Frame(PING, ID, payload).encode(VERSION, LIMIT)
        invalid = [
            (HEADER.pack(2, PING, 0, ID, 0), "unknown version"),
            (HEADER.pack(VERSION, 255, 0, ID, 0), "unknown message type"),
            (valid[:5], "incomplete header"),
            (valid[:-1], "incomplete payload"),
            (Frame(PING, ID, b"{").encode(VERSION, LIMIT), "invalid JSON"),
        ]
        for data, message in invalid:
            with self.subTest(message=message), self.assertLogs(level="WARNING") as logs:
                with self.connect() as connection:
                    connection.sendall(data)
                    connection.shutdown(socket.SHUT_WR)
                    self.assertEqual(connection.recv(1), b"")
                self.assertIn(message, " ".join(logs.output))
        ping(CONFIG, self.server.server_address[1], "ok")

    def test_connection_limit_and_read_timeout(self):
        with self.assertLogs(level="WARNING") as logs, self.connect() as first:
            first.sendall(b"\x01")
            with self.connect() as overflow:
                self.assertEqual(overflow.recv(1), b"")
            self.assertEqual(first.recv(1), b"")
        self.assertIn("connection limit reached", " ".join(logs.output))
        self.assertIn("timed out", " ".join(logs.output))
        ping(CONFIG, self.server.server_address[1], "ok")

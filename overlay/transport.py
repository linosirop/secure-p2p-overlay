"""TCP-соединения и ограничение числа одновременно обслуживаемых клиентов."""

import logging
import socketserver
import threading

from .protocol import ProtocolError


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, timeout, capacity, handler):
        self.timeout = timeout
        self.capacity = threading.BoundedSemaphore(capacity)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.capacity.acquire(blocking=False):
            logging.warning("client=%s connection limit reached", client_address)
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.capacity.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.capacity.release()


class ConnectionHandler(socketserver.StreamRequestHandler):
    def setup(self):
        self.request.settimeout(self.server.timeout)
        super().setup()

    def handle(self):
        try:
            self.server.exchange(self.rfile, self.wfile)
        except (ProtocolError, OSError) as error:
            logging.warning("client=%s %s", self.client_address, error)

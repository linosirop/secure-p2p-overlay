"""Команды узла для демонстрации обмена кадрами."""

import argparse
import json
import logging
import socket
import uuid
from pathlib import Path

from .protocol import (
    MAX_FRAME_PAYLOAD, PING, PONG, RESPONSE, Frame, ProtocolError,
    decode_payload, encode_payload, read_frame,
)
from .transport import ConnectionHandler, TCPServer


def reply_to_pings(reader, writer, config):
    version, limit = config["version"], config["max_frame_payload"]
    while (request := read_frame(reader, version, limit)) is not None:
        if request.kind != PING or request.flags != 0:
            raise ProtocolError("expected PING")
        text = decode_payload(request.payload)
        logging.info("received PING id=%s text=%r", request.request_id.hex(), text)
        reply = Frame(PONG, request.request_id, request.payload, RESPONSE)
        writer.write(reply.encode(version, limit))
        logging.info("sent PONG id=%s", request.request_id.hex())


def ping(config, peer_port, text):
    version, limit = config["version"], config["max_frame_payload"]
    request = Frame(PING, uuid.uuid4().bytes, encode_payload(text))
    encoded = request.encode(version, limit)
    with socket.create_connection((config["host"], peer_port), config["timeout_seconds"],
                                  source_address=(config["host"], 0)) as connection:
        connection.sendall(encoded)
        logging.info("sent PING id=%s from=%s:%s", request.request_id.hex(),
                     *connection.getsockname())
        with connection.makefile("rb") as reader:
            reply = read_frame(reader, version, limit)
    if reply is None or reply.kind != PONG or reply.flags != RESPONSE:
        raise ProtocolError("expected PONG")
    if reply.request_id != request.request_id:
        raise ProtocolError("response request_id mismatch")
    if decode_payload(reply.payload) != text:
        raise ProtocolError("response text mismatch")
    logging.info("received PONG id=%s text=%r", reply.request_id.hex(), text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("serve")
    client = subcommands.add_parser("ping")
    client.add_argument("peer_port", type=int)
    client.add_argument("text")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        config = json.loads(args.config.read_text(encoding="utf-8"))
        if not 1 <= config["max_frame_payload"] <= MAX_FRAME_PAYLOAD:
            raise ValueError("invalid max_frame_payload")
        if args.command == "ping":
            ping(config, args.peer_port, args.text)
        else:
            address = (config["host"], config["port"])
            with TCPServer(address, config["timeout_seconds"],
                           config["max_connections"], ConnectionHandler) as server:
                server.exchange = lambda reader, writer: reply_to_pings(reader, writer, config)
                logging.info("listening on %s:%s", *server.server_address)
                server.serve_forever()
    except (OSError, KeyError, ValueError) as error:
        logging.error("%s", error)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

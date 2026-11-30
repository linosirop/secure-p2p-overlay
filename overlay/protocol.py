"""Бинарный заголовок и JSON для PING/PONG."""

import json
import struct
from dataclasses import dataclass

HEADER = struct.Struct("!BBH16sI")
MAX_FRAME_PAYLOAD = 65_536
PING, PONG = 1, 2
RESPONSE = 1


class ProtocolError(ValueError):
    pass


@dataclass(frozen=True)
class Frame:
    kind: int
    request_id: bytes
    payload: bytes
    flags: int = 0

    def encode(self, version, limit):
        if len(self.payload) > limit:
            raise ProtocolError("payload exceeds limit")
        return HEADER.pack(version, self.kind, self.flags, self.request_id,
                           len(self.payload)) + self.payload


def read_frame(stream, version, limit):
    header = stream.read(HEADER.size)
    if not header:
        return None
    if len(header) != HEADER.size:
        raise ProtocolError("incomplete header")
    wire_version, kind, flags, request_id, length = HEADER.unpack(header)
    if wire_version != version:
        raise ProtocolError("unknown version")
    if kind not in (PING, PONG):
        raise ProtocolError("unknown message type")
    if length > limit:
        raise ProtocolError("payload exceeds limit")
    payload = stream.read(length)
    if len(payload) != length:
        raise ProtocolError("incomplete payload")
    return Frame(kind, request_id, payload, flags)


def encode_payload(text):
    return json.dumps({"text": text}, ensure_ascii=False).encode("utf-8")


def decode_payload(payload):
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ProtocolError("invalid JSON payload") from error
    if not isinstance(value, dict) or value.keys() != {"text"} or not isinstance(value["text"], str):
        raise ProtocolError("payload must contain a single string field: text")
    return value["text"]

"""DNS wire bytes shared by the capture and collector input paths."""

from __future__ import annotations

import base64
import binascii


PACKET_BYTES = 256


def encode_query(payload: bytes) -> tuple[bytes, int] | None:
    """Keep the first 256 bytes of a DNS query and zero-pad shorter messages."""
    if len(payload) < 12 or payload[2] & 0x80 or payload[4:6] == b"\x00\x00":
        return None
    packet = payload[:PACKET_BYTES]
    return packet.ljust(PACKET_BYTES, b"\x00"), len(packet)


def decode_collector_payload(value: object) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None

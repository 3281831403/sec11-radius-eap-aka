"""EAP-AKA packet attributes, MAC and RES verification.

An EAP-AKA packet has an eight byte header: code, identifier, big endian
length, method type, subtype and two reserved bytes.  Attributes carry a type,
a length in four octet units, a value and zero padding; types are strictly
increasing, unique and registered, fixed size values are exact and padding is
zero.  The RES attribute embeds a two byte bit length that must equal eight
times the value size.  The message authentication code is the first sixteen
bytes of SHA-256 over the session key and the whole packet with the MAC value
zeroed, and the response value is the first eight bytes of SHA-256 over the
session key, the random and the network token.  The exchange walks parse,
attributes, mac, res and accept; a refusal keeps the stage list at the stages
already walked and hands back no session key.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid eap aka"
STAGES = ("parse", "attributes", "mac", "res", "accept")
EAP_TYPE = 23
CODE_RESPONSE = 2
SUBTYPES = (1, 2)
AT_RAND = 1
AT_AUTN = 2
AT_RES = 3
AT_AUTS = 4
AT_MAC = 11
AT_KDF = 20
FIXED_LEN = {AT_RAND: 16, AT_AUTN: 16, AT_AUTS: 14, AT_MAC: 16, AT_KDF: 2}
HEX = "0123456789abcdef"


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def parse_attributes(raw):
    """Decode the attribute list of one packet."""
    data = bytes(raw)
    index = 0
    order = []
    values = {}
    while index < len(data):
        if index + 2 > len(data):
            raise ValueError(ERROR)
        kind = data[index]
        units = data[index + 1]
        # Every registered attribute fits in five four-octet units; the exact
        # total check below rejects anything larger or misaligned.
        if not 1 <= units <= 5:
            raise ValueError(ERROR)
        total = units * 4
        if index + total > len(data):
            raise ValueError(ERROR)
        if kind not in FIXED_LEN and kind != AT_RES:
            raise ValueError(ERROR)
        if kind == AT_RES:
            bit_length = int.from_bytes(data[index + 2 : index + 4], "big")
            if not 32 <= bit_length <= 128 or bit_length % 8 != 0:
                raise ValueError(ERROR)
            value_len = bit_length // 8
            size = 2 + value_len
        else:
            value_len = FIXED_LEN[kind]
            size = value_len
        # The declared total must be exactly the header plus the fixed value
        # rounded up to four octets; no extra octets may hide in an attribute.
        expected_total = (2 + size + 3) // 4 * 4
        if total != expected_total:
            raise ValueError(ERROR)
        if kind == AT_RES:
            value = data[index + 4 : index + 4 + value_len]
        else:
            value = data[index + 2 : index + 2 + value_len]
        padding = data[index + 2 + size : index + total]
        if any(padding):
            raise ValueError(ERROR)
        if order and kind <= order[-1]:
            raise ValueError(ERROR)
        if kind in values:
            raise ValueError(ERROR)
        values[kind] = value
        order.append(kind)
        index += total
    if index != len(data) or not 1 <= len(order) <= 6:
        raise ValueError(ERROR)
    return values


def _header(code, identifier, subtype, payload):
    length = 8 + len(payload)
    return bytes(
        [code, identifier, length >> 8, length & 0xFF, EAP_TYPE, subtype, 0, 0]
    ) + payload


def build_packet(code, identifier, subtype, attributes):
    """Build a packet from an attribute mapping."""
    if not isinstance(attributes, dict) or not 1 <= len(attributes) <= 6:
        raise ValueError(ERROR)
    if subtype not in SUBTYPES or code != CODE_RESPONSE:
        raise ValueError(ERROR)
    payload = b""
    for kind in sorted(attributes):
        value = bytes(attributes[kind])
        if kind not in FIXED_LEN and kind != AT_RES:
            raise ValueError(ERROR)
        if kind == AT_RES:
            if not 4 <= len(value) <= 16:
                raise ValueError(ERROR)
            body = (len(value) * 8).to_bytes(2, "big") + value
        else:
            if len(value) != FIXED_LEN[kind]:
                raise ValueError(ERROR)
            body = value
        total = (2 + len(body) + 3) // 4 * 4
        payload += bytes([kind, total // 4]) + body + b"\x00" * (total - 2 - len(body))
    return _header(code, identifier, subtype, payload).hex()


def parse_packet(data_hex):
    """Read the header and the attribute block of one packet."""
    text = _text(data_hex, 4000)
    if len(text) % 2 or any(char not in HEX for char in text):
        raise ValueError(ERROR)
    raw = bytes.fromhex(text)
    if len(raw) < 10 or len(raw) > 1024:
        raise ValueError(ERROR)
    code = raw[0]
    identifier = raw[1]
    length = int.from_bytes(raw[2:4], "big")
    if code != CODE_RESPONSE or raw[4] != EAP_TYPE:
        raise ValueError(ERROR)
    if length != len(raw):
        raise ValueError(ERROR)
    subtype = raw[5]
    if subtype not in SUBTYPES:
        raise ValueError(ERROR)
    if any(raw[6:8]):
        raise ValueError(ERROR)
    return {
        "code": code,
        "identifier": identifier,
        "subtype": subtype,
        "attributes": parse_attributes(raw[8:]),
        "raw": raw,
    }


def _attribute_offset(raw, kind):
    """Return the header offset of an attribute by walking the TLV structure."""
    index = 8
    end = len(raw)
    while index < end:
        if index + 2 > end:
            return -1
        total = raw[index + 1] * 4
        if total == 0 or index + total > end:
            return -1
        if raw[index] == kind:
            return index
        index += total
    return -1


def verify_mac(packet, key):
    """Check the MAC over the packet with the MAC value zeroed."""
    result = {"state": "rejected", "reason": ""}
    values = packet["attributes"]
    if AT_MAC not in values:
        result["reason"] = "mac_missing"
        return result
    raw = bytearray(packet["raw"])
    position = _attribute_offset(raw, AT_MAC)
    if position < 0 or position + 4 + 16 > len(raw):
        result["reason"] = "mac_missing"
        return result
    # The digest runs over the whole packet with the MAC value set to all zero.
    raw[position + 2 : position + 18] = b"\x00" * 16
    expected = hashlib.sha256(bytes(key) + bytes(raw)).digest()[:16]
    if values[AT_MAC] != expected:
        result["reason"] = "mac_mismatch"
        return result
    result["state"] = "ok"
    return result


def res_value(key, rand, autn):
    """Derive the expected response value."""
    return hashlib.sha256(bytes(key) + bytes(rand) + bytes(autn)).digest()[:8]


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["session_key"] = ""
    return result


def exchange(data_hex, key, identifier):
    """Walk parse, attributes, mac, res and accept."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "session_key": "",
    }
    try:
        packet = parse_packet(data_hex)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_packet")
    if packet["identifier"] != identifier:
        return _reject(result, "parse", "identifier_mismatch")
    values = packet["attributes"]
    if not all(kind in values for kind in (AT_RAND, AT_AUTN, AT_RES, AT_MAC)):
        return _reject(result, "attributes", "attribute_missing")
    verdict = verify_mac(packet, key)
    if verdict["state"] != "ok":
        return _reject(result, "mac", verdict["reason"])
    expected = res_value(key, values[AT_RAND], values[AT_AUTN])
    if values[AT_RES] != expected:
        return _reject(result, "res", "res_mismatch")
    session = hashlib.sha256(bytes(key) + expected).hexdigest()[:16]
    result.update(state="accepted", stage="accept", stages=list(STAGES), session_key=session)
    return result

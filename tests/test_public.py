"""Public smoke tests for EAP-AKA validation."""

from __future__ import annotations

import hashlib

import pytest

from eapaka import (
    AT_AUTN,
    AT_MAC,
    AT_RAND,
    AT_RES,
    STAGES,
    build_packet,
    exchange,
    parse_attributes,
    parse_packet,
    res_value,
    verify_mac,
)

KEY = b"aka-session-key"
RAND = bytes(range(1, 17))
AUTN = bytes(range(17, 33))
IDENT = 7


def res_for(key=KEY):
    return hashlib.sha256(key + RAND + AUTN).digest()[:8]


def res_attr(res):
    return (len(res) * 8).to_bytes(2, "big") + res


def attribute(kind, value, extra=b"", pad=0):
    body = res_attr(value) if kind == AT_RES else value
    body = body + extra
    total = (2 + len(body) + 3) // 4 * 4
    padding = bytes([pad]) * (total - 2 - len(body))
    return bytes([kind, total // 4]) + body + padding


def raw_packet(key=KEY, res=None, attributes=None, subtype=1, ident=IDENT):
    res = res if res is not None else res_for(key)
    if attributes is None:
        attributes = {AT_RAND: RAND, AT_AUTN: AUTN, AT_RES: res, AT_MAC: bytes(16)}
    body = b"".join(attribute(kind, value) for kind, value in attributes.items())
    length = 8 + len(body)
    header = bytes([2, ident, length >> 8, length & 0xFF, 23, subtype, 0, 0])
    packet = bytearray(header + body)
    position = bytes(packet).find(bytes([AT_MAC, 5]))
    packet[position + 2 : position + 18] = b"\x00" * 16
    mac = hashlib.sha256(key + bytes(packet)).digest()[:16]
    packet[position + 2 : position + 18] = mac
    return bytes(packet).hex()


def test_parse_reads_the_header_and_attributes() -> None:
    packet = parse_packet(raw_packet())
    assert packet["code"] == 2
    assert packet["subtype"] == 1
    assert packet["identifier"] == IDENT
    assert packet["attributes"][AT_RAND] == RAND
    assert packet["attributes"][AT_RES] == res_for()
    rebuilt = build_packet(2, IDENT, 1, packet["attributes"])
    assert rebuilt == raw_packet()
    with pytest.raises(ValueError):
        parse_packet(raw_packet().upper())


def test_attributes_are_strict() -> None:
    values = parse_attributes(
        attribute(AT_RAND, RAND) + attribute(AT_AUTN, AUTN) + attribute(AT_RES, res_for())
    )
    assert values[AT_RAND] == RAND
    with pytest.raises(ValueError):
        parse_attributes(attribute(AT_AUTN, AUTN) + attribute(AT_RAND, RAND))
    with pytest.raises(ValueError):
        parse_attributes(attribute(AT_RAND, RAND) + attribute(AT_RAND, RAND))
    with pytest.raises(ValueError):
        parse_attributes(attribute(40, b"x"))
    with pytest.raises(ValueError):
        parse_attributes(attribute(AT_RAND, RAND) + attribute(AT_AUTN, AUTN)[:-1])


def test_res_bit_length_and_padding() -> None:
    body = (40).to_bytes(2, "big") + b"abcde"
    total = 12
    raw = bytes([AT_RES, 3]) + body + bytes([0]) * (total - 2 - len(body))
    assert parse_attributes(raw)[AT_RES] == b"abcde"
    bad_bits = (33).to_bytes(2, "big") + b"abc"
    with pytest.raises(ValueError):
        parse_attributes(bytes([AT_RES, 3]) + bad_bits + bytes([0]) * 4)
    with pytest.raises(ValueError):
        parse_attributes(attribute(AT_RAND, RAND, pad=0x41))
    with pytest.raises(ValueError):
        parse_attributes(attribute(AT_RAND, RAND, extra=bytes(4)))


def test_mac_and_res_are_checked() -> None:
    packet = parse_packet(raw_packet())
    assert verify_mac(packet, KEY)["state"] == "ok"
    assert verify_mac(packet, b"other")["reason"] == "mac_mismatch"
    assert res_value(KEY, RAND, AUTN) == res_for()
    assert res_value(b"other", RAND, AUTN) != res_for()


def test_exchange_walks_all_stages() -> None:
    done = exchange(raw_packet(), KEY, IDENT)
    assert done["state"] == "accepted"
    assert done["stage"] == "accept"
    assert done["stages"] == list(STAGES)
    assert len(done["session_key"]) == 16
    assert exchange(raw_packet(), KEY, IDENT) == done
    wrong_res = exchange(raw_packet(res=b"12345678"), KEY, IDENT)
    assert wrong_res["stage"] == "res"
    assert wrong_res["stages"] == ["parse", "attributes", "mac", "res"]
    assert wrong_res["session_key"] == ""
    wrong_id = exchange(raw_packet(), KEY, 9)
    assert wrong_id["stage"] == "parse"
    assert wrong_id["reason"] == "identifier_mismatch"
    broken = exchange("zz", KEY, IDENT)
    assert broken["stages"] == ["parse"]

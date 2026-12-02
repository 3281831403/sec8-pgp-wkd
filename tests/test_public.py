"""Public smoke tests for web key directory publication."""

from __future__ import annotations

import base64
import hashlib

import pytest

from pgpwkd import (
    armor_decode,
    check_identity,
    check_structure,
    parse_packets,
    select_encryption_subkey,
    wkd_hash,
    wkd_url,
)

NOW = 1_700_000_000
CREATED = 1_600_000_000
DOMAIN = "example.test"


def crc24(data):
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def packet(tag, body, old=False, width=1):
    if old:
        head = bytes([0x80 | (tag << 2) | {1: 0, 2: 1, 4: 2}[width]])
        return head + len(body).to_bytes(width, "big") + body
    count = len(body)
    if count < 192:
        head = bytes([0xC0 | tag, count])
    else:
        head = bytes([0xC0 | tag, ((count - 192) >> 8) + 192, (count - 192) & 0xFF])
    return head + body


def subpacket(kind, payload):
    count = len(payload) + 1
    if count < 192:
        head = bytes([count])
    else:
        head = bytes([((count - 192) >> 8) + 192, (count - 192) & 0xFF])
    return head + bytes([kind]) + payload


def signature(kind=0x13, created=CREATED, flags=0, key_expires=None):
    hashed = subpacket(2, created.to_bytes(4, "big"))
    if key_expires is not None:
        hashed += subpacket(9, key_expires.to_bytes(4, "big"))
    if flags:
        hashed += subpacket(27, bytes([flags]))
    return (
        b"\x04"
        + bytes([kind])
        + b"\x01"
        + b"\x08"
        + len(hashed).to_bytes(2, "big")
        + hashed
        + b"\x00\x00"
        + b"\x00\x00"
    )


def key_body(created, algorithm=1, material=b"\x01"):
    return b"\x04" + created.to_bytes(4, "big") + bytes([algorithm]) + material * 32


def block_bytes(
    created=CREATED,
    algorithm=1,
    uids=("Alice <alice@example.test>",),
    subkeys=None,
    primary_sigs=(),
    sign_uids=True,
    material=b"\x01",
):
    raw = packet(6, key_body(created, algorithm, material))
    for kind in primary_sigs:
        raw += packet(2, signature(kind, created))
    for value in uids:
        raw += packet(13, value.encode("utf-8"))
        if sign_uids:
            raw += packet(2, signature(0x13, created))
    for sub in subkeys or ():
        raw += packet(14, key_body(sub.get("created", created), sub.get("algorithm", 1), sub.get("material", b"\x02")))
        raw += packet(2, signature(sub.get("kind", 0x18), created, sub.get("flags", 0x0C), sub.get("key_expires")))
        if sub.get("revoked"):
            raw += packet(2, signature(0x28, created))
    return raw


def armor(raw, checksum=None):
    body = base64.b64encode(raw).decode("ascii")
    lines = [body[index:index + 64] for index in range(0, len(body), 64)]
    tag = checksum or base64.b64encode(crc24(raw).to_bytes(3, "big")).decode("ascii")
    return "\n".join(
        ["-----BEGIN PGP PUBLIC KEY BLOCK-----", "Comment: test", ""]
        + lines
        + ["=" + tag, "-----END PGP PUBLIC KEY BLOCK-----", ""]
    )


def test_armor_checksum_and_footer_are_required():
    raw = block_bytes()
    assert armor_decode(armor(raw)) == raw
    with pytest.raises(ValueError):
        armor_decode(armor(raw, checksum="AAAA"))
    with pytest.raises(ValueError):
        armor_decode(armor(raw).replace("-----END PGP PUBLIC KEY BLOCK-----", ""))
    with pytest.raises(ValueError):
        armor_decode(armor(raw).replace("BEGIN PGP PUBLIC KEY BLOCK", "BEGIN PGP SIGNATURE"))
    with pytest.raises(ValueError):
        armor_decode(armor(raw).replace("Comment: test", "garbage"))


def test_packet_headers_accept_both_formats():
    body = key_body(CREATED)
    fresh = packet(6, body)
    old = packet(6, body, old=True, width=2)
    assert parse_packets(fresh)[0]["body"] == body
    assert parse_packets(old)[0]["body"] == body
    assert [item["tag"] for item in parse_packets(fresh + packet(13, b"a@b"))] == [6, 13]
    with pytest.raises(ValueError):
        parse_packets(fresh[:-3])
    with pytest.raises(ValueError):
        parse_packets(bytes([0x80 | (6 << 2) | 3, 1, 2]))


def test_structure_needs_uids_signatures_and_bindings():
    assert check_structure(parse_key_block_of())["ok"] is True
    assert check_structure(parse_key_block_of(uids=()))["reason"] == "structure"
    assert check_structure(parse_key_block_of(sign_uids=False))["reason"] == "structure"
    unbound = parse_key_block_of(subkeys=[{"flags": 0x0C, "kind": 0x28}])
    assert check_structure(unbound)["reason"] == "structure"


def test_identity_match_is_literal():
    block = parse_key_block_of(uids=("Alice <alice@example.test>",))
    assert check_identity(block, "alice@example.test")["ok"] is True
    assert check_identity(block, "alice@example.test")["uids"][0]["value"] == "Alice <alice@example.test>"
    assert check_identity(block, "alice+tag@example.test")["reason"] == "identity"
    assert check_identity(block, "alice@example.test.evil")["reason"] == "identity"
    other = parse_key_block_of(uids=("Malice <malice@example.test>",))
    assert check_identity(other, "alice@example.test")["reason"] == "identity"


def test_directory_name_comes_from_the_local_part():
    digest = wkd_hash("alice")
    assert len(digest) == 32
    assert wkd_hash("Alice") == digest
    assert wkd_hash("alice") != wkd_hash("bob")
    assert wkd_url("alice@example.test", DOMAIN) == (
        "https://openpgpkey.example.test/.well-known/openpgpkey/example.test/hu/"
        + digest[:2]
        + "/"
        + digest[2:]
        + "?l=alice"
    )
    with pytest.raises(ValueError):
        wkd_hash("")
    with pytest.raises(ValueError):
        wkd_hash("ali ce")


def parse_key_block_of(**overrides):
    from pgpwkd import parse_key_block

    return parse_key_block(block_bytes(**overrides))
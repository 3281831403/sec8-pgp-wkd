"""OpenPGP key publication for the web key directory.

A published block is an ASCII armored transferable public key.  The armor is
base64 with a CRC24 footer; the payload is a packet stream that starts with a
version four primary key, carries at least one user identifier with its
certification signature, and may add subkeys that are bound to the primary key.
Publication for one address requires a user identifier that names exactly that
address, no revocation, and an encryption subkey that is still alive.  The
directory name is derived from the local part only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib

ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"
ARMOR_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
ARMOR_END = "-----END PGP PUBLIC KEY BLOCK-----"
PRIMARY_KEY = 6
SIGNATURE = 2
USER_ID = 13
SUBKEY = 14
USER_ATTRIBUTE = 17
SIG_CERTIFICATION = 0x13
SIG_SUBKEY_BINDING = 0x18
SIG_KEY_REVOCATION = 0x20
SIG_SUBKEY_REVOCATION = 0x28
FLAG_ENCRYPT = 0x04 | 0x08
ALGORITHMS = (1, 22)


def _bad(reason):
    return {"ok": False, "reason": reason}


def _no(reason):
    return {"ok": False, "reason": reason, "fingerprint": None, "wkd": None,
            "subkey": None, "digest": None}


def crc24(data):
    """The armor checksum over the raw packet bytes."""
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def armor_decode(text):
    """Strip the armor and verify the checksum."""
    if not isinstance(text, str) or not text:
        raise ValueError("armor must be text")
    lines = [line.rstrip("\r") for line in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines or lines[0].strip() != ARMOR_BEGIN:
        raise ValueError("armor header is missing")
    body = []
    checksum = None
    closed = False
    seen_blank = False
    for line in lines[1:]:
        stripped = line.strip()
        if not seen_blank:
            if stripped == "":
                seen_blank = True
                continue
            if ":" not in stripped:
                raise ValueError("armor header line is malformed")
            continue
        if stripped == "":
            continue
        if stripped == ARMOR_END:
            closed = True
            break
        if stripped.startswith("="):
            checksum = stripped[1:]
            continue
        body.append(stripped)
    if not closed:
        raise ValueError("armor footer is missing")
    if not body:
        raise ValueError("armor body is empty")
    payload = "".join(body)
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("armor body is not base64") from exc
    if checksum is None or len(checksum) != 4:
        raise ValueError("armor checksum is missing")
    try:
        expected = base64.b64decode(checksum + "=" * (-len(checksum) % 4), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("armor checksum is malformed") from exc
    if len(expected) != 3:
        raise ValueError("armor checksum is malformed")
    if int.from_bytes(expected, "big") != crc24(raw):
        raise ValueError("armor checksum does not match")
    return raw


def _new_length(data, offset):
    if offset >= len(data):
        raise ValueError("packet is truncated")
    first = data[offset]
    offset += 1
    if first < 192:
        return first, offset
    if first < 224:
        if offset >= len(data):
            raise ValueError("packet length is truncated")
        return ((first - 192) << 8) + data[offset] + 192, offset + 1
    if first == 255:
        if offset + 4 > len(data):
            raise ValueError("packet length is truncated")
        return int.from_bytes(data[offset:offset + 4], "big"), offset + 4
    raise ValueError("partial body lengths are not allowed")


def parse_packets(data):
    """Split one packet stream, accepting both packet header formats."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("packet stream must be bytes")
    data = bytes(data)
    packets = []
    offset = 0
    while offset < len(data):
        first = data[offset]
        offset += 1
        if first & 0x80:
            if not first & 0x40:
                tag = (first >> 2) & 0x0F
                size = first & 0x03
                if size == 3:
                    raise ValueError("indeterminate lengths are not allowed")
                width = {0: 1, 1: 2, 2: 4}[size]
                if offset + width > len(data):
                    raise ValueError("packet length is truncated")
                length = int.from_bytes(data[offset:offset + width], "big")
                offset += width
            else:
                tag = first & 0x3F
                length, offset = _new_length(data, offset)
        else:
            raise ValueError("packet header is malformed")
        end = offset + length
        if end > len(data):
            raise ValueError("packet body is truncated")
        packets.append({"tag": tag, "body": data[offset:end]})
        offset = end
    return packets


def _fingerprint(body):
    digest = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + bytes(body))
    return digest.hexdigest().upper()


def _subpackets(blob):
    found = {}
    offset = 0
    while offset < len(blob):
        first = blob[offset]
        offset += 1
        if first < 192:
            length = first
        elif first < 255:
            if offset >= len(blob):
                raise ValueError("subpacket length is truncated")
            length = ((first - 192) << 8) + blob[offset] + 192
            offset += 1
        else:
            if offset + 4 > len(blob):
                raise ValueError("subpacket length is truncated")
            length = int.from_bytes(blob[offset:offset + 4], "big")
            offset += 4
        if length < 1 or offset + length > len(blob):
            raise ValueError("subpacket body is truncated")
        kind = blob[offset] & 0x7F
        payload = blob[offset + 1:offset + length]
        offset += length
        if kind in found:
            raise ValueError("subpacket is repeated")
        found[kind] = payload
    return found


def parse_signature(body):
    """Read the version four signature header and its subpackets."""
    if len(body) < 6 or body[0] != 4:
        raise ValueError("signature version is not supported")
    kind = body[1]
    hashed_length = int.from_bytes(body[4:6], "big")
    end = 6 + hashed_length
    if end + 2 > len(body):
        raise ValueError("signature is truncated")
    hashed = _subpackets(body[6:end])
    created = None
    if 2 in hashed:
        if len(hashed[2]) != 4:
            raise ValueError("signature creation time is malformed")
        created = int.from_bytes(hashed[2], "big")
    expires = int.from_bytes(hashed[3], "big") if 3 in hashed else None
    key_expires = int.from_bytes(hashed[9], "big") if 9 in hashed else None
    flags = hashed[27][0] if 27 in hashed and hashed[27] else 0
    return {
        "type": kind,
        "created": created,
        "expires": expires,
        "key_expires": key_expires,
        "flags": flags,
    }


def parse_key_block(data):
    """Turn the packet stream into a primary key with uids and subkeys."""
    packets = parse_packets(data)
    if not packets or packets[0]["tag"] != PRIMARY_KEY:
        raise ValueError("primary key packet must come first")
    body = packets[0]["body"]
    if len(body) < 6 or body[0] != 4:
        raise ValueError("only version four keys are supported")
    created = int.from_bytes(body[1:5], "big")
    algorithm = body[5]
    block = {
        "fingerprint": _fingerprint(body),
        "created": created,
        "algorithm": algorithm,
        "uids": [],
        "subkeys": [],
        "signatures": [],
    }
    target = None
    for packet in packets[1:]:
        tag = packet["tag"]
        if tag == USER_ID:
            try:
                value = packet["body"].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("user id is not utf-8") from exc
            if not value:
                raise ValueError("user id is empty")
            target = {"value": value, "signatures": []}
            block["uids"].append(target)
        elif tag == USER_ATTRIBUTE:
            raise ValueError("user attributes are not supported")
        elif tag == SIGNATURE:
            if target is None:
                block["signatures"].append(parse_signature(packet["body"]))
            else:
                target["signatures"].append(parse_signature(packet["body"]))
        elif tag == SUBKEY:
            sub_body = packet["body"]
            if len(sub_body) < 6 or sub_body[0] != 4:
                raise ValueError("only version four subkeys are supported")
            target = {
                "fingerprint": _fingerprint(sub_body),
                "created": int.from_bytes(sub_body[1:5], "big"),
                "algorithm": sub_body[5],
                "signatures": [],
            }
            block["subkeys"].append(target)
        else:
            raise ValueError("unexpected packet tag")
    return block


def check_structure(block):
    """Structural rules that do not depend on the requested address."""
    if not isinstance(block, dict):
        raise ValueError("block must be a mapping")
    if block["algorithm"] not in ALGORITHMS:
        return _bad("structure")
    for key in block["subkeys"]:
        if key["algorithm"] not in ALGORITHMS:
            return _bad("structure")
    if not block["uids"]:
        return _bad("structure")
    for uid in block["uids"]:
        if not uid["signatures"]:
            return _bad("structure")
        if any(sig["type"] != SIG_CERTIFICATION for sig in uid["signatures"]):
            return _bad("structure")
    if any(sig["type"] != SIG_KEY_REVOCATION for sig in block["signatures"]):
        return _bad("structure")
    for key in block["subkeys"]:
        if not any(sig["type"] == SIG_SUBKEY_BINDING for sig in key["signatures"]):
            return _bad("structure")
    return {"ok": True, "reason": None}


def _address_parts(address):
    if not isinstance(address, str) or address.count("@") != 1:
        raise ValueError("address must be one mailbox")
    local, _, domain = address.partition("@")
    if not local or not domain:
        raise ValueError("address needs a local part and a domain")
    if domain != domain.lower() or "." not in domain:
        raise ValueError("domain must be lower case dotted")
    return local, domain


def check_identity(block, address):
    """The block must carry a user id that names the address literally."""
    if not isinstance(block, dict):
        raise ValueError("block must be a mapping")
    local, domain = _address_parts(address)
    if any(sig["type"] == SIG_KEY_REVOCATION for sig in block["signatures"]):
        return _bad("revoked")
    matches = []
    for uid in block["uids"]:
        value = uid["value"]
        if "<" in value and value.rstrip().endswith(">"):
            inside = value[value.rindex("<") + 1:-1]
        else:
            inside = value
        if inside.count("@") != 1:
            continue
        uid_local, _, uid_domain = inside.partition("@")
        if uid_local == local and uid_domain == domain:
            matches.append(uid)
    if not matches:
        return _bad("identity")
    return {"ok": True, "reason": None, "uids": matches}


def _alive(created, window, now):
    """A subkey lives from its creation time for ``window`` seconds."""
    if window is None:
        return True
    return created + window > now


def select_encryption_subkey(block, now):
    """Pick the newest live encryption subkey."""
    if not isinstance(block, dict):
        raise ValueError("block must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    if block["created"] > now:
        return _bad("structure")
    candidates = []
    for key in block["subkeys"]:
        binding = None
        revoked = False
        for sig in key["signatures"]:
            if sig["type"] == SIG_SUBKEY_REVOCATION:
                revoked = True
            elif sig["type"] == SIG_SUBKEY_BINDING:
                binding = sig
        if revoked or binding is None:
            continue
        if not binding["flags"] & FLAG_ENCRYPT:
            continue
        if not _alive(key["created"], binding["key_expires"], now):
            continue
        candidates.append((key["created"], key["fingerprint"], key))
    if not candidates:
        return _bad("subkey")
    # Newest creation wins; ties resolve to the lexicographically smallest
    # (ascending) fingerprint.
    candidates.sort(key=lambda item: (-item[0], item[1]))
    chosen = candidates[0][2]
    return {"ok": True, "reason": None, "subkey": chosen["fingerprint"]}


def wkd_hash(local_part):
    """z-base-32 of the SHA-1 of the lower cased local part."""
    if not isinstance(local_part, str) or not local_part:
        raise ValueError("local part must be a non-empty string")
    folded = local_part.lower()
    for character in folded:
        if not (character.isalnum() or character in "._-"):
            raise ValueError("local part has a character outside the set")
    digest = hashlib.sha1(folded.encode("utf-8")).digest()
    bits = "".join(format(byte, "08b") for byte in digest)
    bits += "0" * ((-len(bits)) % 5)
    return "".join(ZBASE32[int(bits[index:index + 5], 2)] for index in range(0, len(bits), 5))


def wkd_url(address, domain):
    """Build the advanced method location for one mailbox."""
    local, host = _address_parts(address)
    if not isinstance(domain, str) or domain != domain.lower():
        raise ValueError("domain must be lower case")
    if host != domain:
        raise ValueError("address is not in the directory domain")
    folded = local.lower()
    digest = wkd_hash(folded)
    return "https://openpgpkey.%s/.well-known/openpgpkey/%s/hu/%s/%s?l=%s" % (
        domain,
        domain,
        digest[:2],
        digest[2:],
        folded,
    )


def publish(address, armored, policy, now):
    """Run the publication pipeline and report the first failing stage."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    domain = policy.get("domain")
    try:
        _address_parts(address)
    except ValueError:
        return _no("address")
    try:
        raw = armor_decode(armored)
    except ValueError:
        return _no("armor")
    try:
        block = parse_key_block(raw)
    except ValueError:
        return _no("packets")
    stages = (
        ("structure", lambda: check_structure(block)),
        ("identity", lambda: check_identity(block, address)),
        ("subkey", lambda: select_encryption_subkey(block, now)),
    )
    verdict = None
    for _, stage in stages:
        verdict = stage()
        if not verdict["ok"]:
            return _no(verdict["reason"])
    try:
        location = wkd_url(address, domain)
    except ValueError:
        return _no("address")
    return {
        "ok": True,
        "reason": None,
        "fingerprint": block["fingerprint"],
        "subkey": verdict["subkey"],
        "wkd": location,
        "digest": _block_digest(block, address),
    }


def _block_digest(block, address):
    """Fold the published facts into a stable identifier."""
    if not isinstance(block, dict):
        raise ValueError("block must be a mapping")
    canonical = "%s|%s|%s|%s" % (
        block["fingerprint"],
        block["created"],
        address,
        ",".join(sorted(uid["value"] for uid in block["uids"])),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
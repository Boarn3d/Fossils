"""Pure-Python OpenTimestamps v1 binary codec, operation evaluator, and `OtsBackend` Protocol."""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from typing import Protocol

from fossils.git import VerificationError

MAX_OTS_BYTES = 1024 * 1024
_MAX_OTS_DEPTH = 256
_MAX_OTS_NODES = 4096
_MAX_VARBYTES = 8192
_MAX_OP_MSG_BYTES = 4096

OTS_HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
# Fixed 33-byte OpenTimestamps v1 header + OpSHA256 file hash opcode (0x08).
OTS_V1_SHA256_PREFIX = OTS_HEADER_MAGIC + b"\x01\x08"

OP_SHA1 = 0x02
OP_RIPEMD160 = 0x03
OP_SHA256 = 0x08
OP_APPEND = 0xF0
OP_PREPEND = 0xF1
OP_REVERSE = 0xF2
OP_HEXLIFY = 0xF3

BITCOIN_ATTESTATION_TAG = bytes.fromhex("0588960d73d71901")
PENDING_ATTESTATION_TAG = bytes.fromhex("83dfe30d2ef90c8e")

_UNARY_OPCODES = frozenset({OP_SHA1, OP_RIPEMD160, OP_SHA256, OP_REVERSE, OP_HEXLIFY})
_BINARY_OPCODES = frozenset({OP_APPEND, OP_PREPEND})
_PENDING_URI_RE = re.compile(r"\A[A-Za-z0-9\-._/:]+\Z")


@dataclass(frozen=True)
class OtsResult:
    """Verified OpenTimestamps attestation metadata."""

    block_height: int
    block_time: int | None = None
    verified_by: str | None = None


class PendingOtsError(VerificationError):
    """Raised when an `.ots` receipt has no complete Bitcoin block attestation yet."""


class OtsBackend(Protocol):
    """Injectable OpenTimestamps client boundary.

    `verify_strict` contract shared by all backends:
    - Rejects malformed/non-SHA256 headers and root-digest mismatches (`VerificationError`).
    - Raises `PendingOtsError` when no complete Bitcoin attestation exists.
    - Strictly verifies the returned earliest `block_height` and rejects any unverified
      Bitcoin attestation at an earlier height (`< block_height`).

    Backend-specific extras:
    - `NativeOtsBackend` verifies *every* Bitcoin attestation branch (including `> block_height`)
      and populates `OtsResult.block_time` from the validated 80-byte block header.
    - `CliOtsBackend` delegates to upstream `ots verify` (which stops after the first verified
      earliest block) plus an `ots info` cross-check against `< block_height`; higher unvisited
      branches are not checked by upstream `ots` and `OtsResult.block_time` is `None`.
    """

    def stamp(self, signed_bytes: bytes) -> bytes: ...

    def upgrade(self, ots_bytes: bytes) -> bytes: ...

    def verify_strict(self, signed_bytes: bytes, ots_bytes: bytes) -> OtsResult: ...

    def inspect_structure(
        self,
        ots_bytes: bytes,
        *,
        expected_signed_sha256: bytes | None = None,
    ) -> OtsResult: ...


# --- Pure-Python RIPEMD-160 (ISO/IEC 10118-3; avoids OpenSSL 3 disabled-algorithm failures) ---

_RMD_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RMD_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_RMD_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_RMD_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_RMD_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rol32(val: int, shift: int) -> int:
    val &= 0xFFFFFFFF
    return ((val << shift) | (val >> (32 - shift))) & 0xFFFFFFFF


def _rmd_f(rnd: int, x: int, y: int, z: int) -> int:
    if rnd == 0:
        return x ^ y ^ z
    if rnd == 1:
        return (x & y) | (~x & z)
    if rnd == 2:
        return (x | ~y) ^ z
    if rnd == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _ripemd160(data: bytes) -> bytes:
    """Compute a 20-byte RIPEMD-160 digest in pure Python."""
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for offset in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, offset)
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j // 16
            t = (_rol32(al + _rmd_f(rnd, bl, cl, dl) + x[_RMD_RL[j]] + _RMD_KL[rnd], _RMD_SL[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t
            t = (_rol32(ar + _rmd_f(4 - rnd, br, cr, dr) + x[_RMD_RR[j]] + _RMD_KR[rnd], _RMD_SR[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, t
        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


# --- Varuint / varbytes wire primitives ---

def _encode_varuint(value: int) -> bytes:
    if value < 0:
        raise ValueError("OTS varuint must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _encode_varbytes(data: bytes) -> bytes:
    return _encode_varuint(len(data)) + data


class _Reader:
    """Bounded binary cursor over untrusted OTS proof bytes."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.nodes = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read_byte(self) -> int:
        if self.pos >= len(self.data):
            raise VerificationError("truncated OTS proof")
        val = self.data[self.pos]
        self.pos += 1
        return val

    def read_exact(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise VerificationError("truncated OTS proof")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def read_varuint(self) -> int:
        value = 0
        shift = 0
        for _ in range(10):
            byte = self.read_byte()
            value |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return value
            shift += 7
        raise VerificationError("OTS varuint overflow")

    def read_varbytes(self, *, min_len: int = 0, max_len: int = _MAX_VARBYTES) -> bytes:
        length = self.read_varuint()
        if length < min_len or length > max_len:
            raise VerificationError(f"OTS varbytes length {length} out of bounds [{min_len}, {max_len}]")
        return self.read_exact(length)


# --- OTS operations, attestations, and timestamp tree ---

@dataclass(frozen=True)
class OtsOp:
    """A single OTS transformation step (unary hash/encoding or binary append/prepend)."""

    opcode: int
    arg: bytes = b""

    def apply(self, msg: bytes) -> bytes:
        if self.opcode == OP_SHA256:
            return hashlib.sha256(msg).digest()
        if self.opcode == OP_SHA1:
            return hashlib.sha1(msg).digest()
        if self.opcode == OP_RIPEMD160:
            return _ripemd160(msg)
        if self.opcode == OP_APPEND:
            out = msg + self.arg
        elif self.opcode == OP_PREPEND:
            out = self.arg + msg
        elif self.opcode == OP_REVERSE:
            out = msg[::-1]
        elif self.opcode == OP_HEXLIFY:
            out = msg.hex().encode("ascii")
        else:
            raise VerificationError(f"unsupported OTS opcode: 0x{self.opcode:02x}")
        if len(out) > _MAX_OP_MSG_BYTES:
            raise VerificationError(f"OTS operation output exceeds {_MAX_OP_MSG_BYTES} bytes")
        return out

    def serialize(self) -> bytes:
        if self.opcode in _UNARY_OPCODES:
            return bytes([self.opcode])
        if self.opcode in _BINARY_OPCODES:
            return bytes([self.opcode]) + _encode_varbytes(self.arg)
        raise VerificationError(f"unsupported OTS opcode: 0x{self.opcode:02x}")


@dataclass(frozen=True)
class BitcoinAttestation:
    """Bitcoin block header merkle-root attestation at `height`."""

    height: int

    def serialize(self) -> bytes:
        return b"\x00" + BITCOIN_ATTESTATION_TAG + _encode_varbytes(_encode_varuint(self.height))


@dataclass(frozen=True)
class PendingAttestation:
    """Unconfirmed calendar server attestation awaiting block inclusion."""

    uri: str

    def serialize(self) -> bytes:
        payload = _encode_varbytes(self.uri.encode("ascii"))
        return b"\x00" + PENDING_ATTESTATION_TAG + _encode_varbytes(payload)


@dataclass(frozen=True)
class UnknownAttestation:
    """Opaque non-Bitcoin attestation preserved losslessly during round-trips."""

    tag: bytes
    payload: bytes

    def serialize(self) -> bytes:
        return b"\x00" + self.tag + _encode_varbytes(self.payload)


Attestation = BitcoinAttestation | PendingAttestation | UnknownAttestation


@dataclass
class Timestamp:
    """Node in an OpenTimestamps commitment tree."""

    msg: bytes
    attestations: list[Attestation] = field(default_factory=list)
    ops: dict[OtsOp, Timestamp] = field(default_factory=dict)

    def clone(self) -> Timestamp:
        """Return an independent deep copy of this timestamp tree iteratively."""
        root_copy = Timestamp(msg=self.msg, attestations=list(self.attestations))
        stack: list[tuple[Timestamp, Timestamp]] = [(self, root_copy)]
        while stack:
            src, dst = stack.pop()
            for op, child in src.ops.items():
                child_copy = Timestamp(msg=child.msg, attestations=list(child.attestations))
                dst.ops[op] = child_copy
                stack.append((child, child_copy))
        return root_copy

    def merge(self, other: Timestamp) -> bool:
        """Merge `other` into this timestamp node in-place; return True iff anything changed."""
        if other.msg != self.msg:
            raise VerificationError("cannot merge OTS timestamps with mismatched messages")
        changed = False
        seen = set(self.attestations)
        new_atts: list[Attestation] = []
        for att in other.attestations:
            if att not in seen:
                if len(self.attestations) + len(new_atts) >= _MAX_OTS_NODES:
                    raise VerificationError(
                        f"OTS timestamp node exceeds maximum attestation count {_MAX_OTS_NODES}"
                    )
                seen.add(att)
                new_atts.append(att)
        if new_atts:
            self.attestations.extend(new_atts)
            changed = True
        for op, child in other.ops.items():
            if op in self.ops:
                if self.ops[op].merge(child):
                    changed = True
            else:
                self.ops[op] = child
                changed = True
        return changed

    def iter_attestations(self) -> list[tuple[bytes, Attestation]]:
        """Return all `(leaf_msg, attestation)` pairs reachable in this tree."""
        found: list[tuple[bytes, Attestation]] = []
        for att in self.attestations:
            found.append((self.msg, att))
        for child in self.ops.values():
            found.extend(child.iter_attestations())
        return found

    def iter_pending_nodes(self) -> list[tuple[Timestamp, PendingAttestation]]:
        """Return all `(node, PendingAttestation)` pairs in this tree."""
        found: list[tuple[Timestamp, PendingAttestation]] = []
        for att in self.attestations:
            if isinstance(att, PendingAttestation):
                found.append((self, att))
        for child in self.ops.values():
            found.extend(child.iter_pending_nodes())
        return found

    def bitcoin_attestations(self) -> list[tuple[int, bytes]]:
        """Return all `(block_height, expected_merkle_root_bytes)` leaves in this tree."""
        result: list[tuple[int, bytes]] = []
        for msg, att in self.iter_attestations():
            if isinstance(att, BitcoinAttestation):
                if len(msg) != 32:
                    raise VerificationError(
                        f"Bitcoin block attestation leaf must be 32 bytes, got {len(msg)}"
                    )
                result.append((att.height, msg))
        return result

    def validate_limits(
        self,
        *,
        max_depth: int = _MAX_OTS_DEPTH,
        max_nodes: int = _MAX_OTS_NODES,
    ) -> None:
        """Validate cumulative tree depth and node+attestation count (matching parser limits)."""
        nodes = 0
        stack: list[tuple[Timestamp, int]] = [(self, 0)]
        while stack:
            ts, depth = stack.pop()
            if depth > max_depth:
                raise VerificationError(f"OTS timestamp tree exceeds maximum depth {max_depth}")
            nodes += 1 + len(ts.attestations)
            if nodes > max_nodes:
                raise VerificationError(f"OTS timestamp tree exceeds maximum node count {max_nodes}")
            for child in ts.ops.values():
                stack.append((child, depth + 1))

    def serialize(self) -> bytes:
        entries: list[bytes] = [att.serialize() for att in self.attestations]
        for op, child in self.ops.items():
            entries.append(op.serialize() + child.serialize())
        if not entries:
            raise VerificationError("cannot serialize empty OTS timestamp node")
        out = bytearray()
        for entry in entries[:-1]:
            out.append(0xFF)
            out.extend(entry)
        out.extend(entries[-1])
        return bytes(out)


def _deserialize_attestation(reader: _Reader) -> Attestation:
    tag = reader.read_exact(8)
    payload = reader.read_varbytes(max_len=_MAX_VARBYTES)
    if tag == BITCOIN_ATTESTATION_TAG:
        sub = _Reader(payload)
        height = sub.read_varuint()
        if sub.remaining() != 0:
            raise VerificationError("trailing bytes in Bitcoin attestation payload")
        if height <= 0:
            raise VerificationError(f"invalid Bitcoin block height in OTS proof: {height}")
        return BitcoinAttestation(height=height)
    if tag == PENDING_ATTESTATION_TAG:
        sub = _Reader(payload)
        uri_raw = sub.read_varbytes(min_len=1, max_len=1000)
        if sub.remaining() != 0:
            raise VerificationError("trailing bytes in Pending attestation payload")
        try:
            uri = uri_raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise VerificationError("non-ASCII URI in OTS PendingAttestation") from exc
        if _PENDING_URI_RE.fullmatch(uri) is None:
            raise VerificationError(f"invalid character in OTS calendar URI: {uri!r}")
        return PendingAttestation(uri=uri)
    return UnknownAttestation(tag=tag, payload=payload)


def _deserialize_timestamp(reader: _Reader, msg: bytes, depth: int) -> Timestamp:
    if depth > _MAX_OTS_DEPTH:
        raise VerificationError(f"OTS timestamp tree exceeds maximum depth {_MAX_OTS_DEPTH}")
    reader.nodes += 1
    if reader.nodes > _MAX_OTS_NODES:
        raise VerificationError(f"OTS timestamp tree exceeds maximum node count {_MAX_OTS_NODES}")

    ts = Timestamp(msg=msg)
    seen_attestations: set[Attestation] = set()
    while True:
        tag = reader.read_byte()
        more = tag == 0xFF
        entry_tag = reader.read_byte() if more else tag
        if entry_tag == 0x00:
            reader.nodes += 1
            if reader.nodes > _MAX_OTS_NODES:
                raise VerificationError(
                    f"OTS timestamp tree exceeds maximum node count {_MAX_OTS_NODES}"
                )
            att = _deserialize_attestation(reader)
            if att not in seen_attestations:
                seen_attestations.add(att)
                ts.attestations.append(att)
        elif entry_tag in _UNARY_OPCODES:
            op = OtsOp(entry_tag)
            if op in ts.ops:
                raise VerificationError(f"duplicate OTS operation 0x{entry_tag:02x} at same node")
            ts.ops[op] = _deserialize_timestamp(reader, op.apply(msg), depth + 1)
        elif entry_tag in _BINARY_OPCODES:
            arg = reader.read_varbytes(min_len=1, max_len=_MAX_OP_MSG_BYTES)
            op = OtsOp(entry_tag, arg)
            if op in ts.ops:
                raise VerificationError(f"duplicate OTS operation 0x{entry_tag:02x} at same node")
            ts.ops[op] = _deserialize_timestamp(reader, op.apply(msg), depth + 1)
        else:
            raise VerificationError(f"unsupported OTS opcode: 0x{entry_tag:02x}")
        if not more:
            return ts


def validate_ots_header(ots_bytes: bytes) -> bytes:
    """Validate OTS v1 SHA-256 header and size cap, returning the 32-byte root digest."""
    if not ots_bytes:
        raise VerificationError("empty OTS proof")
    if len(ots_bytes) > MAX_OTS_BYTES:
        raise VerificationError(
            f"OTS proof size {len(ots_bytes)} exceeds maximum allowed {MAX_OTS_BYTES} bytes"
        )
    if len(ots_bytes) < len(OTS_V1_SHA256_PREFIX) + 32 or not ots_bytes.startswith(
        OTS_V1_SHA256_PREFIX
    ):
        raise VerificationError("OTS proof must use v1 SHA-256 header")
    prefix_len = len(OTS_V1_SHA256_PREFIX)
    return ots_bytes[prefix_len : prefix_len + 32]


def parse_ots_proof(
    ots_bytes: bytes,
    *,
    expected_signed_sha256: bytes | None = None,
) -> Timestamp:
    """Parse and evaluate a complete OTS v1 SHA-256 proof file into a `Timestamp` tree."""
    root_digest = validate_ots_header(ots_bytes)
    if expected_signed_sha256 is not None and root_digest != expected_signed_sha256:
        raise VerificationError("OTS root digest does not match SHA-256 of signed bytes")
    reader = _Reader(ots_bytes[len(OTS_V1_SHA256_PREFIX) + 32 :])
    ts = _deserialize_timestamp(reader, root_digest, depth=0)
    if reader.remaining() != 0:
        raise VerificationError("trailing bytes after OTS proof")
    return ts


def parse_ots_fragment(fragment_bytes: bytes, initial_msg: bytes) -> Timestamp:
    """Parse a raw calendar response fragment rooted at `initial_msg` (no file header)."""
    if not fragment_bytes or len(fragment_bytes) > MAX_OTS_BYTES:
        raise VerificationError("invalid OTS calendar response size")
    reader = _Reader(fragment_bytes)
    ts = _deserialize_timestamp(reader, initial_msg, depth=0)
    if reader.remaining() != 0:
        raise VerificationError("trailing bytes in OTS calendar response")
    return ts


def serialize_ots_proof(root: Timestamp) -> bytes:
    """Serialize a SHA-256-rooted `Timestamp` tree into a complete OTS v1 `.ots` file."""
    if len(root.msg) != 32:
        raise VerificationError(f"OTS SHA-256 root message must be 32 bytes, got {len(root.msg)}")
    root.validate_limits()
    raw = OTS_V1_SHA256_PREFIX + root.msg + root.serialize()
    if len(raw) > MAX_OTS_BYTES:
        raise VerificationError(
            f"serialized OTS proof size {len(raw)} exceeds maximum allowed {MAX_OTS_BYTES} bytes"
        )
    return raw

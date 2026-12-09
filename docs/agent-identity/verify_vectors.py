"""Recompute docs/agent-identity/test-vectors.json independently of any Agent Identity implementation.

Usage: python verify_vectors.py [--table] [--self-test] [--print-csr] [path/to/test-vectors.json]

Every http_signature case and sequence runs through a CONTRACT.agent-identity.md §6 evaluator written from the
contract text alone. It has its own parser for the RFC 8941 subset the profile uses, because a
structured-field library keeps only the last of repeated keys and accepts non-canonical base64,
which are exactly what §6 step 1 must reject. Each negative case is also checked for isolation:
with its failing step bypassed, the request must not fail later for another reason.
--table prints one row per case. --self-test builds, from the file's positive cases and test keys,
the step-1 violations that no vector covers yet.
Request signatures, channel proofs, CSRs and certificates are ECDSA P-384 with SHA-384, and signatures are raw
96-byte r||s with each half left-padded to 48 bytes (CONTRACT.agent-identity.md §4, §6, §7.3).
Every test key except RFC 6979's derives from a seed (seeded_key, rsa_test_key), so the vectors can be rebuilt.
The csr entries are generated from seeded keys by cryptography's CSR builder or, for encodings it cannot emit, by a
DER encoder of this script; --print-csr prints them, and the checks read each CSR with a DER parser of their own.
rfc6979_a_2_6 holds RFC 6979's published P-384 / SHA-384 answers, which check this script's signing and verification.
Requires the `cryptography` package.
"""
import argparse, base64, functools, hashlib, json, math, os, re, sys
from collections import namedtuple
from decimal import Decimal, ROUND_HALF_EVEN
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

problems, notes = [], []
det = {"ok": 0, "total": 0}


def check(cond, msg):
    if not cond:
        problems.append(msg)
    return bool(cond)


# ---------------------------------------------------------------------------- crypto helpers

def b64(b): return base64.b64encode(b).decode()
def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def sec1(pub): return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
def cn(cert): return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
HALF = 48  # bytes in each of r and s for P-384 (CONTRACT.agent-identity.md §6)
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # SEC 2 §2.4.2
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973  # SEC 2 §2.5.1
P256, P384 = ec.SECP256R1(), ec.SECP384R1()


def seeded_key(seed, curve=P384):
    """The EC test key for `seed`: d = SHA-384(seed) mod n on P-384, SHA-256(seed) mod n on P-256."""
    digest, order = (hashlib.sha256, P256_ORDER) if isinstance(curve, ec.SECP256R1) else (hashlib.sha384, P384_ORDER)
    return ec.derive_private_key(int.from_bytes(digest(seed.encode()).digest(), "big") % order, curve)


def raw_to_der(raw): return encode_dss_signature(int.from_bytes(raw[:len(raw) // 2], "big"), int.from_bytes(raw[len(raw) // 2:], "big"))


def der_to_raw(der, half=HALF):
    r, s = decode_dss_signature(der)
    return r.to_bytes(half, "big") + s.to_bytes(half, "big")


def verify_raw(pub, msg, raw):
    """ECDSA P-384 / SHA-384, raw 96-byte r||s (CONTRACT.agent-identity.md §6, §7.3)."""
    if len(raw) != 2 * HALF or not isinstance(pub.curve, ec.SECP384R1):
        return False
    try:
        pub.verify(raw_to_der(raw), msg, ec.ECDSA(hashes.SHA384()))
        return True
    except (InvalidSignature, ValueError):
        return False


def sign_raw(key, msg):
    return der_to_raw(key.sign(msg, ec.ECDSA(hashes.SHA384(), deterministic_signing=True)))


def p256_key():
    """A P-256 test key, d = SHA-256(seed) mod n: the vectors' 64-byte signatures are what it signs, as a P-256 signer would."""
    return seeded_key("agent-identity test vector p256-signer", P256)


def is_p256_signature(msg, raw):
    """Whether `raw` is p256_key()'s RFC 6979 ECDSA P-256 / SHA-256 signature over `msg`, raw 64-byte r||s."""
    der = p256_key().sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return raw == der_to_raw(der, 32)


def signed_by(issuer_pub, cert):
    """`cert` is signed with ecdsa-with-SHA384 by `issuer_pub` (CONTRACT.agent-identity.md §4)."""
    if cert.signature_algorithm_oid != x509.SignatureAlgorithmOID.ECDSA_WITH_SHA384:
        return False
    try:
        issuer_pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA384()))
        return True
    except InvalidSignature:
        return False


def check_deterministic(name, key, msg, raw):
    try:
        mine = sign_raw(key, msg)
    except Exception as e:
        print("deterministic signing unavailable:", e)
        return
    det["total"] += 1
    if check(mine == raw, f"{name}: signature is not the RFC 6979 deterministic signature"):
        det["ok"] += 1


# ---------------------------------------------------------------------------- base64

B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def b64_canonical(text):
    """Standard base64 with padding, in its canonical form (CONTRACT.agent-identity.md §6; RFC 4648 §3.2, §3.5, §4)."""
    data = text.rstrip("=")
    pad = len(text) - len(data)
    if any(c not in B64_ALPHABET for c in data):
        raise ValueError("character outside the base64 alphabet")
    if pad == 0 and len(data) % 4:
        raise ValueError("padding missing")
    if len(text) % 4 or pad > 2:
        raise ValueError("wrong padding")
    if pad and B64_ALPHABET.index(data[-1]) & (0b1111 if pad == 2 else 0b11):
        raise ValueError("non-zero pad bits")
    out = base64.b64decode(text, validate=True)
    if b64(out) != text:
        raise ValueError("not canonical")
    return out


def b64_lenient(text):
    """What RFC 8941 §4.2.7 lets a parser accept: padding missing, non-zero pad bits."""
    data = text.rstrip("=")
    if any(c not in B64_ALPHABET for c in data) or len(data) % 4 == 1:
        raise ValueError("not base64")
    return base64.b64decode(data + "=" * (-len(data) % 4))


# ---------------------------------------------------------------------------- RFC 8941 subset

class SFError(ValueError):
    pass


class Token(str):
    """sf-token, kept apart from sf-string."""


class Bytes:
    """sf-binary; the raw text is kept so that its canonical form can be checked."""
    def __init__(self, text): self.text = text
    def __repr__(self): return f":{self.text}:"


class InnerList(list):
    pass


LCALPHA = set("abcdefghijklmnopqrstuvwxyz")
DIGIT = set("0123456789")
ALPHA = LCALPHA | set("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
KEY_CHARS = LCALPHA | DIGIT | set("_-.*")
TOKEN_CHARS = ALPHA | DIGIT | set("!#$%&'*+-.^_`|~:/")


class _Input:
    def __init__(self, text):
        if any(not (0x20 <= ord(c) <= 0x7E or c == "\t") for c in text):
            raise SFError("non-printable or non-ASCII character")
        self.s, self.i = text, 0

    def peek(self): return self.s[self.i] if self.i < len(self.s) else ""

    def take(self):
        c = self.peek()
        self.i += 1
        return c

    def skip(self, chars):
        while self.peek() and self.peek() in chars:
            self.i += 1


def parse_dictionary(text):
    """RFC 8941 §4.2.2, except that every member is returned in order, repeated keys included."""
    p = _Input(text)
    p.skip(" ")
    members = []
    while p.peek():
        key = _key(p)
        if p.peek() == "=":
            p.take()
            members.append((key, _inner_list(p) if p.peek() == "(" else _item(p)))
        else:
            members.append((key, (True, _params(p))))
        p.skip(" \t")
        if not p.peek():
            break
        if p.take() != ",":
            raise SFError(f"expected ',' at offset {p.i - 1}")
        p.skip(" \t")
        if not p.peek():
            raise SFError("trailing comma")
    return members


def _key(p):
    if not (p.peek() in LCALPHA or p.peek() == "*"):
        raise SFError(f"bad key at offset {p.i}")
    start = p.i
    while p.peek() and p.peek() in KEY_CHARS:
        p.i += 1
    return p.s[start:p.i]


def _params(p):
    params = []  # a list, so that a repeated parameter stays visible
    while p.peek() == ";":
        p.take()
        p.skip(" ")
        key, value = _key(p), True
        if p.peek() == "=":
            p.take()
            value = _bare(p)
        params.append((key, value))
    return params


def _item(p):
    return _bare(p), _params(p)


def _inner_list(p):
    p.take()
    items = InnerList()
    while p.peek():
        p.skip(" ")
        if p.peek() == ")":
            p.take()
            return items, _params(p)
        items.append(_item(p))
        if p.peek() not in (" ", ")"):
            raise SFError(f"bad inner list at offset {p.i}")
    raise SFError("unterminated inner list")


def _bare(p):
    c = p.peek()
    if c == "-" or c in DIGIT:
        return _number(p)
    if c == '"':
        return _string(p)
    if c == "*" or c in ALPHA:
        start = p.i
        p.take()
        while p.peek() and p.peek() in TOKEN_CHARS:
            p.i += 1
        return Token(p.s[start:p.i])
    if c == ":":
        p.take()
        end = p.s.find(":", p.i)
        if end < 0:
            raise SFError("unterminated byte sequence")
        text, p.i = p.s[p.i:end], end + 1
        if any(ch not in B64_ALPHABET + "=" for ch in text):
            raise SFError("byte sequence outside the base64 alphabet")
        return Bytes(text)
    if c == "?":
        p.take()
        b = p.take()
        if b not in ("0", "1"):
            raise SFError("bad boolean")
        return b == "1"
    raise SFError(f"bad item at offset {p.i}")


def _number(p):
    neg = p.peek() == "-"
    if neg:
        p.take()
    if not (p.peek() and p.peek() in DIGIT):
        raise SFError("bad number")
    num, decimal = "", False
    while p.peek() and (p.peek() in DIGIT or (p.peek() == "." and not decimal)):
        if p.peek() == ".":
            if len(num) > 12:
                raise SFError("decimal too long")
            decimal = True
        num += p.take()
        if len(num) > (16 if decimal else 15):
            raise SFError("number too long")
    if not decimal:
        return -int(num) if neg else int(num)
    if num.endswith(".") or len(num.split(".")[1]) > 3:
        raise SFError("bad decimal")
    return Decimal(("-" if neg else "") + num)


def _string(p):
    p.take()
    out = []
    while p.peek():
        c = p.take()
        if c == "\\":
            c = p.take()
            if c not in ('"', "\\"):
                raise SFError("bad escape")
        elif c == '"':
            return "".join(out)
        elif c == "\t":
            raise SFError("bad string character")
        out.append(c)
    raise SFError("unterminated string")


def ser_bare(v):
    """RFC 8941 §4.1.3 - §4.1.9."""
    if isinstance(v, bool):
        return "?1" if v else "?0"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, Decimal):
        i, f = format(v.quantize(Decimal("0.001"), ROUND_HALF_EVEN), "f").split(".")
        return f"{i}.{f.rstrip('0') or '0'}"
    if isinstance(v, Token):
        return str(v)
    if isinstance(v, str):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    try:
        return f":{b64(b64_lenient(v.text))}:"
    except ValueError:
        return f":{v.text}:"


def ser_params(params):
    return "".join(f";{k}" if v is True else f";{k}={ser_bare(v)}" for k, v in params)


def ser_item(item):
    return ser_bare(item[0]) + ser_params(item[1])


def ser_inner_list(items, params):
    return "(" + " ".join(ser_item(i) for i in items) + ")" + ser_params(params)


def ser_dictionary(members):
    return ", ".join(k if v[0] is True else f"{k}={ser_member(v)}" for k, v in members)


def ser_member(v):
    return ser_inner_list(*v) if isinstance(v[0], InnerList) else ser_item(v)


def is_type(v, t):
    if t is int:
        return isinstance(v, int) and not isinstance(v, bool)
    return isinstance(v, str) and not isinstance(v, Token)


def coerce(v, t):
    """The value a verifier that ignores RFC 8941 types would read, or None."""
    if is_type(v, t):
        return v
    if t is int:
        if isinstance(v, Decimal) and v == v.to_integral_value():
            return int(v)
        return int(v) if isinstance(v, str) and re.fullmatch(r"-?\d+", v) else None
    if isinstance(v, Token):
        return str(v)
    try:
        return b64_lenient(v.text).decode("ascii") if isinstance(v, Bytes) else None
    except (ValueError, UnicodeDecodeError):
        return None


URL_ALPHABET = B64_ALPHABET[:62] + "-_"


def is_b64url(text, size):
    """`base64url` (CONTRACT.agent-identity.md Definitions: RFC 4648 §5, no padding) of exactly `size` bytes, in canonical form."""
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        return False
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return len(raw) == size and b64u(raw) == text


def b64url_lenient(text):
    """The bytes a lenient decoder reads from base64url text: either alphabet, any padding, pad bits ignored."""
    data = text.rstrip("=").replace("+", "-").replace("/", "_")
    if not re.fullmatch(r"[A-Za-z0-9_-]*", data) or len(data) % 4 == 1:
        return None
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def normalized_thumbprint(text):
    """The thumbprint a verifier without the keyid format check would look up."""
    raw = b64url_lenient(text)
    return None if raw is None else b64u(raw)


# ---------------------------------------------------------------------------- CONTRACT.agent-identity.md §6 evaluator

SI = "signature_invalid"
OPERATIONS = {  # §6 table: endpoint -> (tag, covered components, accepted statuses, validity rule)
    "renew": ("renew", ("@method", "content-digest"), ("current", "pending"), "grace"),
    "confirm": ("confirm", ("@method",), ("pending", "current"), "unexpired"),
    "check-in": ("check-in", ("@method", "content-digest"), ("current", "pending"), "unexpired"),
    "connect": ("connect", ("@method",), ("current", "pending"), "unexpired"),
}
PARAMS = {"created": int, "expires": int, "nonce": str, "keyid": str, "alg": str, "tag": str}
ALG = "ecdsa-p384-sha384"
RULES = {  # rule -> (step, code)
    "parse": (1, SI), "dup": (1, SI), "label": (1, SI), "member": (1, SI), "member-param": (1, SI), "params": (1, SI),
    "param-type": (1, SI), "keyid-format": (1, SI), "nonce-format": (1, SI), "b64": (1, SI), "alg": (1, SI),
    "components": (1, SI), "component-param": (1, SI), "digest-member": (1, SI), "digest-param": (1, SI),
    "tag": (2, SI), "window": (3, "clock_skew"),
    "keyid": (4, "identity_unknown"), "revoked": (4, "identity_revoked"), "validity": (4, "certificate_expired"),
    "digest": (5, SI), "signature": (5, SI), "nonce": (6, SI),
}
RELAXABLE = set(RULES) - {"parse", "signature", "nonce"}
Outcome = namedtuple("Outcome", "code step rule detail")


class Reject(Exception):
    def __init__(self, rule, detail):
        super().__init__(detail)
        self.rule, self.detail = rule, detail


def evaluate(req, registry, nonces, relax=frozenset(), keys=None, derived=None, trace=None):
    """Run §6 steps 1-6 on `req` and return `ok` or the outcome of the earliest failing step.

    `relax` names rules to bypass, as a verifier missing them would; for a relaxed `keyid`, `keys`
    (thumbprint -> public key) supplies the claimed key, and `derived` supplies derived component
    values that the request does not carry. `trace["base"]` receives the signature base."""
    try:
        _evaluate(req, registry, nonces, relax, keys or {}, derived or {}, {} if trace is None else trace)
        return Outcome("ok", None, None, "")
    except Reject as r:
        step, code = RULES[r.rule]
        return Outcome(code, step, r.rule, r.detail)


def _evaluate(req, registry, nonces, relax, keys, derived, trace):
    tag, components, statuses, validity = OPERATIONS[req["endpoint"]]
    headers = {k.lower(): v for k, v in req["headers"].items()}
    now = req["now"]

    def need(ok, rule, detail):
        if not ok and rule not in relax:
            raise Reject(rule, detail)
        return ok

    def dictionary(name):
        if name not in headers:
            raise Reject("parse", f"{name} missing")
        try:
            members = parse_dictionary(headers[name])
        except SFError as e:
            raise Reject("parse", f"{name}: {e}")
        keys_ = [k for k, _ in members]
        need(len(set(keys_)) == len(keys_), "dup", f"{name}: repeated member in {keys_}")
        return dict(members)  # as an RFC 8941 parser: the last value, at the first position

    # Step 1 (§6): one `sig` member in each field; exact parameters and types; no member or component
    # parameters; keyid and nonce formats; canonical base64; alg; exact components; one sha-256 digest.
    inputs, signatures = dictionary("signature-input"), dictionary("signature")
    need(list(inputs) == ["sig"] and list(signatures) == ["sig"], "label",
         f"labels {list(inputs)} / {list(signatures)}, want exactly one signature labelled sig")
    label = "sig" if "sig" in inputs else next(iter(inputs), None)
    if label not in signatures:
        raise Reject("label", f"no Signature member for label {label!r}")
    (inner, sig_params), (sig_value, value_params) = inputs[label], signatures[label]
    if not need(isinstance(inner, InnerList) and isinstance(sig_value, Bytes), "member",
                "Signature-Input member is not an inner list, or Signature member is not a byte sequence"):
        raise Reject("member", "member types unusable")
    need(not value_params, "member-param", f"parameter on the Signature member: {ser_params(value_params)}")
    names = [k for k, _ in sig_params]
    need(len(set(names)) == len(names), "dup", f"repeated signature parameter in {names}")
    params = dict(sig_params)
    need(set(params) == set(PARAMS), "params", f"parameters {list(params)}")
    need(all(is_type(params[k], t) for k, t in PARAMS.items() if k in params), "param-type",
         "wrong type: " + ser_params([(k, params[k]) for k, t in PARAMS.items() if k in params and not is_type(params[k], t)]))
    p = {k: v for k, t in PARAMS.items() if k in params for v in [coerce(params[k], t)] if v is not None}
    keyid, nonce = p.get("keyid"), p.get("nonce")
    need(keyid is None or is_b64url(keyid, 32), "keyid-format", f"keyid {keyid!r} is not a thumbprint")
    need(nonce is None or is_b64url(nonce, 16), "nonce-format", f"nonce {nonce!r} is not base64url of 16 bytes")
    need(p.get("alg") == ALG, "alg", f"alg {params.get('alg')!r}")
    need(all(is_type(n, str) for n, _ in inner) and tuple(n for n, _ in inner) == components,
         "components", f"covered {ser_inner_list(inner, [])}, want {components} for {req['endpoint']}")
    need(not any(ps for _, ps in inner), "component-param", f"parameter on a covered component: {ser_inner_list(inner, [])}")
    digest_text = None
    if "content-digest" in components:  # §6: a header the operation does not cover is ignored
        if need("content-digest" in headers, "digest-member", "Content-Digest missing"):
            digests = dictionary("content-digest")
            member = digests.get("sha-256")
            usable = member is not None and isinstance(member[0], Bytes)
            need(list(digests) == ["sha-256"] and usable, "digest-member",
                 f"Content-Digest members {list(digests)}, want exactly one sha-256 byte sequence")
            need(not (member and member[1]), "digest-param", "parameter on the Content-Digest member")
            digest_text = member[0].text if usable else None

    def decode(text, what):
        try:
            return b64_canonical(text)
        except ValueError as e:
            need(False, "b64", f"{what}: {e}")
        try:
            return b64_lenient(text)
        except ValueError as e:
            raise Reject("b64", f"{what}: {e}")

    signature = decode(sig_value.text, "Signature")
    digest = decode(digest_text, "Content-Digest") if digest_text is not None else None

    # Step 2: tag.
    need(p.get("tag") == tag, "tag", f"tag {params.get('tag')!r} sent to {req['endpoint']}")

    # Step 3: window.
    created, expires = p.get("created"), p.get("expires")
    need(created is not None and expires is not None and 0 < expires - created <= 300
         and created <= now + 60 and expires >= now - 60, "window", f"created={created} expires={expires} now={now}")

    # Step 4: registered certificate, status, revocation, the operation's validity rule.
    cert = registry.get(keyid)
    if cert is None and keyid is not None and "keyid-format" in relax and normalized_thumbprint(keyid) in registry:
        keyid = normalized_thumbprint(keyid)
        cert = registry[keyid]
    if not need(cert is not None and cert["status"] in statuses, "keyid",
                f"keyid {keyid!r} " + ("not registered" if cert is None else f"has status {cert['status']}")):
        if cert is None:
            if keyid not in keys:
                raise Reject("keyid", f"keyid {keyid!r}: no test key to continue with")
            cert = {"public_key": keys[keyid], "revoked": False, "not_before": None, "not_after": None}
    need(not cert["revoked"], "revoked", "identity revoked")
    if cert["not_after"] is not None:
        nb, na = cert["not_before"], cert["not_after"]
        # §6: unexpired while now <= notAfter; renew grace while now < notAfter + (notAfter - notBefore).
        valid = now < na + (na - nb) if validity == "grace" else now <= na
        need(valid, "validity", f"now={now} notBefore={nb} notAfter={na} ({validity})")

    # Step 5: content-digest for renew and check-in, then the signature.
    if "content-digest" in components:
        body = (req.get("body") or "").encode()
        need(digest == hashlib.sha256(body).digest(), "digest", "Content-Digest != SHA-256(body)")
    trace["base"] = base = signature_base(req, headers, inner, list(params.items()), derived)
    need(verify_raw(cert["public_key"], base.encode(), signature), "signature",
         f"{len(signature)}-byte signature does not verify over the recomputed base")

    # Step 6: each (keyid, nonce) at most once, committed only now.
    need(nonce is None or (keyid, nonce) not in nonces, "nonce", "(keyid, nonce) already accepted")
    if nonce is not None:
        nonces.add((keyid, nonce))


def signature_base(req, headers, inner, params, derived):
    """RFC 9421 §2.5, with @signature-params serialized from the received member (§2.3).

    Component parameters only reach here when a relaxed run bypasses `component-param`;
    `sf` and `key` on a dictionary field then follow RFC 9421 §2.1.1 and §2.1.2."""
    lines = []
    for name, ps in inner:
        opts = dict(ps)
        if not is_type(name, str):
            raise Reject("components", f"unsupported component {ser_item((name, ps))}")
        if name == "@method" and not ps:
            value = req["method"]
        elif name in derived and not ps:
            value = derived[name]
        elif not name.startswith("@") and name in headers and set(opts) <= {"sf", "key"}:
            value = headers[name].strip(" \t")
            if ps:
                try:
                    members = dict(parse_dictionary(value))
                    value = ser_member(members[opts["key"]]) if "key" in opts else ser_dictionary(members.items())
                except (SFError, KeyError, TypeError) as e:
                    raise Reject("components", f"component {ser_item((name, ps))}: {e}")
        elif ps:
            raise Reject("components", f"unsupported component {ser_item((name, ps))}")
        else:
            raise Reject("signature", f"component {name!r} cannot be derived from the request")
        lines.append(f"{ser_item((name, ps))}: {value}")
    lines.append(f'"@signature-params": {ser_inner_list(inner, params)}')
    return "\n".join(lines)


# ---------------------------------------------------------------------------- vector material

ROOT_SEED = "agent-identity test vector root"


def check_material(V):
    """Keys, root and registered certificates; returns the evaluator's registry and the test keys."""
    keys, leaves = {}, []
    for k in V["keys"]:
        key = serialization.load_der_private_key(base64.b64decode(k["private_key_pkcs8"]), None)
        name = k["name"]
        check(b64(sec1(key.public_key())) == k["public_key_sec1"], f"key {name}: public_key_sec1 mismatch")
        seed = f"agent-identity test vector key.{name}"
        check(isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == "secp384r1"
              and key.private_numbers().private_value == seeded_key(seed).private_numbers().private_value,
              f"key {name}: not the P-384 key d = SHA-384({seed!r}) mod n")
        der = base64.b64decode(k["certificate"])
        cert = x509.load_der_x509_certificate(der)
        check(b64u(hashlib.sha256(der).digest()) == k["thumbprint"], f"key {name}: thumbprint != base64url(SHA-256(cert DER))")
        check(sec1(cert.public_key()) == sec1(key.public_key()), f"key {name}: certificate holds another public key")
        check(cn(cert) == k["identity_id"], f"key {name}: CN != identity_id")
        leaves.append((f"key {name}", cert, k["identity_id"]))
        keys[name] = {"name": name, "private": key, "public": key.public_key(), "thumbprint": k["thumbprint"],
                      "certificate": k["certificate"]}

    root_der = base64.b64decode(V["root"]["certificate"])
    root = x509.load_der_x509_certificate(root_der)
    rpub = root.public_key()
    check(isinstance(rpub, ec.EllipticCurvePublicKey) and rpub.curve.name == "secp384r1", "root: not P-384")
    check(signed_by(rpub, root), "root: not self-signed with ecdsa-with-SHA384")
    check(sec1(rpub) == sec1(seeded_key(ROOT_SEED).public_key()), f"root: not the P-384 key d = SHA-384({ROOT_SEED!r}) mod n")
    check(b64(sec1(p256_key().public_key())) in V["description"], "description: does not publish the P-256 test key")
    try:
        ca = root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        cert_sign = root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign
    except x509.ExtensionNotFound:
        ca = cert_sign = False
    check(ca and cert_sign, "root: basicConstraints cA and key usage keyCertSign required (section 4)")
    check(b64u(hashlib.sha256(root_der).digest()) == V["root"]["thumbprint"], "root: thumbprint mismatch")
    check(b64(sec1(rpub)) == V["root"]["public_key_sec1"], "root: public_key_sec1 mismatch")
    years = (root.not_valid_after_utc - root.not_valid_before_utc).days / 365.25
    check(9.9 < years < 10.1, f"root: validity {years:.2f} y")
    print("root CN:", cn(root), f"validity {years:.2f} y")

    registry = {}
    for r in V["http_signature"]["registered"]:
        name = r.get("name")
        der = base64.b64decode(r["certificate"])
        c = x509.load_der_x509_certificate(der)
        check(b64u(hashlib.sha256(der).digest()) == r["keyid"], f"registered {name}: keyid != base64url(SHA-256(cert DER))")
        check(b64(sec1(c.public_key())) == r["public_key_sec1"], f"registered {name}: public key mismatch")
        leaves.append((f"registered {name}", c, r["identity_id"]))
        check((int(c.not_valid_before_utc.timestamp()), int(c.not_valid_after_utc.timestamp())) == (r["not_before"], r["not_after"]),
              f"registered {name}: not_before/not_after differ from the certificate")
        check(r["certificate_status"] in ("current", "pending", "retired"), f"registered {name}: status {r['certificate_status']}")
        if name in keys:
            check(keys[name]["certificate"] == r["certificate"], f"registered {name}: certificate differs from keys[{name}]")
        registry[r["keyid"]] = {"name": name, "public_key": c.public_key(), "status": r["certificate_status"],
                                "revoked": r["identity_revoked"], "not_before": r["not_before"], "not_after": r["not_after"]}
    for what, c, identity_id in leaves:
        check_leaf(what, c, identity_id, root)
    print("registered certs:", len(registry))
    return registry, keys


def check_leaf(what, c, identity_id, root):
    """Section 4 leaf profile: a P-384 key signed by the root with ecdsa-with-SHA384 and expiring no later than it,
    CN and SAN URI naming the identity, EKU clientAuth, KU digitalSignature, the enrollment URL extension once,
    and no other extension except authority and subject key identifiers."""
    pub = c.public_key()
    check(isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name == "secp384r1", f"{what}: not a P-384 key")
    check(c.issuer == root.subject and signed_by(root.public_key(), c), f"{what}: not signed by the root with ecdsa-with-SHA384")
    check(c.not_valid_after_utc <= root.not_valid_after_utc, f"{what}: notAfter is after the root's (section 4 caps it)")
    check(cn(c) == identity_id, f"{what}: CN {cn(c)} != identity_id")
    try:
        exts = {e.oid: e for e in c.extensions}
    except (x509.DuplicateExtension, ValueError) as err:
        check(False, f"{what}: extensions unreadable: {err}")
        return
    def value(cls):
        return exts[cls.oid].value if cls.oid in exts else None
    san = value(x509.SubjectAlternativeName)
    check(san is not None and list(san) == [x509.UniformResourceIdentifier(f"urn:uuid:{identity_id}")], f"{what}: SAN is not exactly the URI urn:uuid:<identity_id>")
    eku = value(x509.ExtendedKeyUsage)
    check(eku is not None and list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH], f"{what}: EKU is not exactly clientAuth")
    ku = value(x509.KeyUsage)
    check(ku == x509.KeyUsage(True, False, False, False, False, False, False, False, False), f"{what}: KU is not exactly digitalSignature")
    url = exts.get(x509.ObjectIdentifier("1.3.6.1.4.1.32473.1.1"))
    try:
        tag, text, end = der_read(url.value.value) if url and isinstance(url.value, x509.UnrecognizedExtension) else (None, b"", 0)
    except ValueError:
        tag = None
    check(url is not None and not url.critical and tag == 0x16 and end == len(url.value.value) and text == CSR_ENROLLMENT_URL.encode(),
          f"{what}: the enrollment URL extension is not one non-critical IA5String holding {CSR_ENROLLMENT_URL}")
    allowed = {x509.SubjectAlternativeName.oid, x509.ExtendedKeyUsage.oid, x509.KeyUsage.oid, x509.AuthorityKeyIdentifier.oid,
               x509.SubjectKeyIdentifier.oid, x509.ObjectIdentifier("1.3.6.1.4.1.32473.1.1")}
    others = sorted(o.dotted_string for o in set(exts) - allowed)
    check(not others, f"{what}: extensions section 4 does not allow on a leaf: {others}")


# ---------------------------------------------------------------------------- http_signature cases

ORDER_WORDS = {"tag": (2, SI), "window": (3, "clock_skew"), "keyid": (4, "identity_unknown")}
CODE_STEPS = {"clock_skew": {3}, "identity_unknown": {4}, "identity_revoked": {4}, "certificate_expired": {4}}


def fmt(o): return "ok" if o.code == "ok" else f"{o.code} at step {o.step} ({o.rule}: {o.detail})"
def short(o): return "ok" if o.code == "ok" else f"{o.step}:{o.rule}"


def intended_steps(case):
    d = case.get("description", "")
    m = re.search(r"\bstep (\d)(?:/(\d))?", d)
    if m:
        return {int(g) for g in m.groups() if g}
    m = re.search(r"(\w+) is checked first", d)
    if m and m.group(1) in ORDER_WORDS:
        return {ORDER_WORDS[m.group(1)][0]}
    return CODE_STEPS.get(case["expected"])


def lenient_view(case):
    """(keyid, nonce, signature bytes, notes) as a lenient RFC 8941 parser reads the request."""
    try:
        h = {k.lower(): v for k, v in case["headers"].items()}
        inputs, sigs = dict(parse_dictionary(h["signature-input"])), dict(parse_dictionary(h["signature"]))
        label = "sig" if "sig" in inputs else next(iter(inputs))
        params = dict(inputs[label][1])
        text = sigs[label][0].text
    except (KeyError, StopIteration, SFError, TypeError, AttributeError):
        return None, None, b"", ["request unreadable"]
    try:
        raw, how = b64_canonical(text), []
    except ValueError:
        try:
            raw, how = b64_lenient(text), ["lenient base64"]
        except ValueError:
            raw, how = b"", ["signature not base64"]
    return params.get("keyid"), params.get("nonce"), raw, how


def derived_components(case):
    """Derived components a case does not carry (e.g. @path), valued as its signature_base states them."""
    out = {}
    for line in case.get("signature_base", "").split("\n"):
        m = re.match(r'"(@[a-z-]+)": (.*)$', line)
        if m and m.group(1) not in ("@method", "@signature-params"):
            out[m.group(1)] = m.group(2)
    return out


def claimed_key(keyid, by_thumb, lenient=False):
    """The test key a keyid claims; `lenient` decodes it as a verifier without the keyid format check would,
    and looks the key up by the decoded thumbprint bytes."""
    if not lenient or keyid is None:
        return by_thumb.get(keyid)
    thumb = b64url_lenient(keyid)
    return next((k for k in by_thumb.values() if thumb is not None and b64url_lenient(k["thumbprint"]) == thumb), None)


def stated_signature(case, by_thumb, lenient_keyid=False):
    """Verify the case's signature over its stated signature_base: (claimed key verifies, signer, claimed key, notes)."""
    keyid, _, raw, how = lenient_view(case)
    claimed = claimed_key(keyid, by_thumb, lenient_keyid)
    if lenient_keyid and claimed is not None and claimed["thumbprint"] != keyid:
        how = how + ["keyid decoded leniently"]
    msg = case.get("signature_base", "").encode()
    if len(raw) == 64 and is_p256_signature(msg, raw):
        return False, None, claimed, how + ["64 bytes, the P-256 test key's signature"]
    if len(raw) != 2 * HALF:
        try:
            raw, how = der_to_raw(raw), how + ["DER"]
        except (ValueError, OverflowError):
            prefix = claimed is not None and sign_raw(claimed["private"], msg).startswith(raw)
            return False, None, claimed, how + [f"{len(raw)} bytes" + (f", a prefix of {claimed['name']}'s RFC 6979 signature" if prefix else "")]
    signer = next((k for k in by_thumb.values() if verify_raw(k["public"], msg, raw)), None)
    if signer:
        check_deterministic(f"{case['name']} (over its signature_base)", signer["private"], msg, raw)
    return signer is not None and signer is claimed, signer and signer["name"], claimed, how


def relax_chain(case, registry, by_thumb, derived):
    """Bypass each failing step in turn, as a verifier missing it would, until the request passes or cannot go on."""
    pubs = {t: k["public"] for t, k in by_thumb.items()}
    relax, chain = set(), []
    while True:
        out = evaluate(case, registry, set(), relax=frozenset(relax), keys=pubs, derived=derived)
        if out.rule in relax:  # a bypassed rule that still cannot go on
            chain[-1] = out
            return chain
        chain.append(out)
        if out.code == "ok" or out.rule not in RELAXABLE:
            return chain
        relax.add(out.rule)


def every_label_verifies(case, by_thumb, derived):
    """For each labelled signature, whether it verifies over its own base under its own keyid."""
    h = {k.lower(): v for k, v in case["headers"].items()}
    try:
        inputs, sigs = dict(parse_dictionary(h["signature-input"])), dict(parse_dictionary(h["signature"]))
    except (KeyError, SFError):
        return []
    result = []
    for label, (inner, params) in inputs.items():
        k = by_thumb.get(dict(params).get("keyid"))
        try:
            base = signature_base(case, h, inner, list(dict(params).items()), derived)
            result.append(k is not None and label in sigs and verify_raw(k["public"], base.encode(), b64_lenient(sigs[label][0].text)))
        except (Reject, ValueError, TypeError, AttributeError):
            result.append(False)
    return result


# Rejected signatures that differ from a valid one in length only: their length, and how to recover the valid one.
LENGTH_REPAIRS = {
    "signature_leading_zero_removed": (95, lambda raw: b"\x00" + raw),
    "signature_trailing_byte": (97, lambda raw: raw[:-1]),
    "leading_zero_removed": (95, lambda raw: b"\x00" + raw),
    "trailing_byte": (97, lambda raw: raw[:-1]),
}


def check_negative(case, out, registry, by_thumb):
    name, expected, desc = case["name"], case["expected"], case.get("description", "")
    intended = intended_steps(case)
    if intended and out.step is not None:
        check(out.step in intended, f"{name}: rejected at step {out.step} ({out.rule}: {out.detail}), "
                                    f"but its description names step {'/'.join(map(str, sorted(intended)))}")
    derived = derived_components(case)
    chain = relax_chain(case, registry, by_thumb, derived)
    claimed_ok, signer, claimed, how = stated_signature(case, by_thumb, lenient_keyid=out.rule == "keyid-format")
    keyid = lenient_view(case)[0]
    iso = ["chain " + " > ".join(short(o) for o in chain)]
    claims = claimed["name"] if claimed else (keyid or "no keyid")
    iso.append((f"base signed by {signer}" + (" (claimed)" if claimed_ok else f" (claims {claims})")) if signer else "base: no test key verifies")
    iso += how + [f"{d} from signature_base" for d in derived]
    if name == "p256_signature":
        check(any("P-256 test key" in h for h in how), f"{name}: its signature is not the P-256 test key's over its signature_base")
    if name in LENGTH_REPAIRS:
        size, repair = LENGTH_REPAIRS[name]
        raw = lenient_view(case)[2]
        check(len(raw) == size and claimed is not None and verify_raw(claimed["public"], case["signature_base"].encode(), repair(raw)),
              f"{name}: not a {size}-byte signature that becomes valid once its length is repaired")
    labels = every_label_verifies(case, by_thumb, derived)
    if len(labels) > 1:
        iso.append(f"{labels.count(True)}/{len(labels)} labelled signatures verify")
        check(all(labels), f"{name}: not every labelled signature verifies, so a verifier choosing another label rejects it at step 5")
    if out.step is not None and out.step < 5:
        if expected == SI or re.search(r"\b(correctly|validly) signed\b", desc):
            check(claimed_ok or (claimed is None and signer), f"{name}: rejected at step {out.step}, but its signature "
                  f"does not verify over its signature_base under the key it claims, so step 5 would reject it too")
        late = [o for o in chain[1:] if o.step == 5]
        bypassed = sorted({o.step for o in chain if o.step and o.step < 5})
        steps = f"step{'s' if len(bypassed) > 1 else ''} {' and '.join(map(str, bypassed))}"
        check(not late, f"{name}: with {steps} bypassed it still fails at step 5 ({late[0].detail if late else ''}), "
                        f"so a verifier missing {steps} would reject it for the wrong reason")
    if "checked first" in desc:
        want = sorted(ORDER_WORDS[w] for w in ORDER_WORDS if re.search(rf"\b{w}\b", desc.split(":")[0], re.I))
        got = [(o.step, o.code) for o in chain[:len(want)]]
        check(len(want) > 1 and got == want, f"{name}: ordering chain {got}, want {want}")
    return "; ".join(iso)


def check_positive(case, registry, by_thumb):
    name = case["name"]
    trace = {}
    evaluate(case, registry, set(), trace=trace)
    check(trace.get("base") == case["signature_base"], f"{name}: recomputed signature base differs from the vector")
    claimed_ok = stated_signature(case, by_thumb)[0]
    check(claimed_ok, f"{name}: signature does not verify under the claimed key")
    params = dict(dict(parse_dictionary(case["headers"]["signature-input"]))["sig"][1])
    check(params["expires"] == params["created"] + 60, f"{name}: expires != created + 60 (section 6: the agent sets it)")
    keyid, nonce, raw, _ = lenient_view(case)
    signer = by_thumb.get(keyid)
    def candidate(i):
        other = b64u(hashlib.sha256(f"{NONCE_SEARCH} {i}".encode()).digest()[:16])
        return sign_raw(signer["private"], case["signature_base"].replace(f'nonce="{nonce}"', f'nonce="{other}"').encode())
    check_zero_padding(name, case.get("description", ""), raw, candidate if signer else None)
    return "positive: base, signature, RFC 6979"


NONCE_SEARCH = "agent-identity test vector zero-padded nonce"  # nonce i = base64url(SHA-256(f"{NONCE_SEARCH} {i}")[:16])
CHALLENGE_SEARCH = "agent-identity test vector channel challenge"  # challenge i = SHA-256(f"{CHALLENGE_SEARCH} {i}")
ZERO_PADDED = re.compile(r"\b(?P<half>[rs]) is zero-padded(?: and its second byte, 0x(?P<second>[0-9a-f]{2}), is below 0x80)?")


def check_zero_padding(name, description, raw, candidate):
    """A description saying `r is zero-padded` or `s is zero-padded` names a half below 2^376, whose first byte is 0
    (section 6); one adding `and its second byte, 0x.., is below 0x80` names a half below 2^375, which a minimal
    two's-complement encoding also writes in 47 bytes. `i = <n>)` names the search index, recomputed here: the
    first `i` whose `candidate(i)` signature has that property gives `raw`."""
    m = ZERO_PADDED.search(description)
    if not m:
        return
    at = 0 if m["half"] == "r" else HALF
    def padded(sig):
        return len(sig) == 2 * HALF and sig[at] == 0 and (m["second"] is None or sig[at + 1] < 0x80)
    check(padded(raw), f"{name}: {m['half']} is not zero-padded as its description says")
    if m["second"] is not None:
        check(raw[at + 1] == int(m["second"], 16), f"{name}: the second byte of {m['half']} is not 0x{m['second']}")
    index = re.search(r"\bi = (\d+)\)", description)
    if check(index and candidate, f"{name}: no search index to recompute"):
        i = int(index[1])
        first = next((j for j in range(i + 1) if padded(candidate(j))), None)
        check(first == i and candidate(i) == raw, f"{name}: the search gives i = {first}, not the stated {i} with this signature")


def check_http(V, registry, keys, show_table):
    by_thumb = {k["thumbprint"]: k for k in keys.values()}
    cases = V["http_signature"]["cases"]
    check(len({c["name"] for c in cases}) == len(cases), "http cases: duplicate names")
    rows, n_ok = [], 0
    for case in cases:
        out = evaluate(case, registry, set())
        check(out.code == case["expected"], f"{case['name']}: evaluator returns {fmt(out)}, vector expects {case['expected']}")
        if case["expected"] == "ok":
            iso, n_ok = check_positive(case, registry, by_thumb), n_ok + 1
        else:
            iso = check_negative(case, out, registry, by_thumb)
        rows.append((case, out, iso))
    print("http ok cases verified:", n_ok)
    print(f"http cases evaluated: {len(cases)} ({len(cases) - n_ok} negative, each checked for isolation)")
    if show_table:
        print("| case | expected | result | step (rule) | named step | isolation |")
        print("|---|---|---|---|---|---|")
        for case, out, iso in rows:
            steps = "/".join(map(str, sorted(intended_steps(case) or []))) if case["expected"] != "ok" else ""
            print(f"| {case['name']} | {case['expected']} | {out.code} | {short(out) if out.step else '-'} | {steps} | {iso} |")
    return {c["name"]: c for c in cases}


def check_sequences(V, registry, by_name, show_table):
    seqs = V["http_signature"]["sequences"]
    n, rows = 0, []
    for seq in seqs:
        name = seq["name"]
        check(len(seq["steps"]) == len(seq["expected"]), f"sequence {name}: steps and expected differ in length")
        nonces, done = set(), []
        for i, (step, want) in enumerate(zip(seq["steps"], seq["expected"]), 1):
            case = by_name.get(step)
            if not check(case is not None, f"sequence {name}: unknown case {step}"):
                break
            out, alone = evaluate(case, registry, nonces), evaluate(case, registry, set())
            n += 1
            rows.append(f"| {name} #{i}: {step} | {want} | {out.code} | {short(out) if out.step else '-'} | alone: {short(alone)} |")
            check(out.code == want, f"sequence {name} step {i} ({step}): {fmt(out)}, want {want}")
            pair = lenient_view(case)[:2]
            if want != "ok" and alone.code == "ok":
                check(out.step == 6, f"sequence {name} step {i}: rejected at step {out.step}, want the replay check (step 6)")
            elif want != "ok" and any(o.code == "ok" and p == pair for p, o in done):
                notes.append(f"sequence {name} step {i} ({step}) reuses an accepted (keyid, nonce) but fails at step "
                             f"{out.step} ({out.rule}) even alone, so the nonce store does not decide it")
            if out.code == "ok" and any(o.code != "ok" for _, o in done):
                if not any(o.code != "ok" and p == pair for p, o in done):
                    notes.append(f"sequence {name} step {i}: no rejected step shares its (keyid, nonce)")
            done.append((pair, out))
    print(f"sequences evaluated: {len(seqs)} ({n} steps)")
    if show_table:
        print("| sequence step | expected | result | step (rule) | same case, empty nonce store |")
        print("|---|---|---|---|---|")
        print("\n".join(rows))


# ---------------------------------------------------------------------------- other vectors

def check_channel_proof(V, keys, by_name):
    cp = V["channel_proof"]
    domain = b"devolutions-agent-identity/v1/channel-proof"
    challenge = base64.b64decode(cp["challenge"])
    check(len(challenge) == 32, "channel proof: challenge not 32 bytes")
    nonce = cp["connect_nonce"].encode()
    msg = domain + b"\x00" + challenge + nonce
    check(msg.hex() == cp["message_hex"], "channel proof: message_hex != domain||0x00||challenge||nonce")
    connect_case = by_name[cp["connect_case"]]
    keyid, case_nonce, _, _ = lenient_view(connect_case)
    check(case_nonce == cp["connect_nonce"], "channel proof: nonce not the connect case nonce")
    device = keys[cp["device"]]
    check(keyid == device["thumbprint"], "channel proof: connect case not signed by the proof's device")
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), base64.b64decode(cp["public_key_sec1"]))
    check(sec1(pub) == sec1(device["public"]), "channel proof: public_key_sec1 is not the device's key")
    others = [k for k in keys.values() if k["name"] != cp["device"]]
    # Isolation: each rejected proof is a well-formed proof over the input its description names, so it fails for
    # that input alone.
    altered = {
        "wrong_challenge": domain + b"\x00" + challenge[:-1] + bytes([challenge[-1] ^ 1]) + nonce,
        "wrong_nonce": domain + b"\x00" + challenge + lenient_view(by_name["valid_renew"])[1].encode(),
        "missing_separator": domain + challenge + nonce,
        "wrong_domain": b"devolutions-agent-identity/v2/channel-proof" + b"\x00" + challenge + nonce,
    }
    def candidate(i):
        return sign_raw(device["private"], domain + b"\x00" + hashlib.sha256(f"{CHALLENGE_SEARCH} {i}".encode()).digest() + nonce)
    for c in cp["cases"]:
        name, raw, case_msg = c["name"], base64.b64decode(c["proof"]), msg
        if "challenge" in c:  # a case with its own challenge is a proof over it instead
            case_msg = domain + b"\x00" + base64.b64decode(c["challenge"]) + nonce
            check(len(base64.b64decode(c["challenge"])) == 32 and case_msg.hex() == c.get("message_hex"),
                  f"channel proof {name}: message_hex != domain||0x00||its challenge||nonce")
        got = verify_raw(pub, case_msg, raw)
        check(got == c["expected_valid"], f"channel proof {name}: verify={got}, expected {c['expected_valid']}")
        check_zero_padding(f"channel proof {name}", c.get("description", ""), raw, candidate)
        if c["expected_valid"]:
            check_deterministic(f"channel proof {name}", device["private"], case_msg, raw)
        elif name in LENGTH_REPAIRS:
            size, repair = LENGTH_REPAIRS[name]
            check(len(raw) == size and verify_raw(pub, msg, repair(raw)), f"channel proof {name}: not a {size}-byte proof that becomes valid once its length is repaired")
        elif name in altered:
            check(verify_raw(pub, altered[name], raw), f"channel proof {name}: not a proof over the input its description names")
        elif name == "wrong_key":
            check(any(verify_raw(k["public"], msg, raw) for k in others), "channel proof wrong_key: no other test key signed the message")
        elif name == "der_encoded":
            check(verify_raw(pub, msg, der_to_raw(raw)), "channel proof der_encoded: not the DER form of a valid proof")
        elif name == "p256_signature":
            check(is_p256_signature(msg, raw), "channel proof p256_signature: not the P-256 test key's 64-byte signature over the message")
        else:
            check(name == "empty" and raw == b"", f"channel proof {name}: no isolation check")
    print("channel proof cases:", len(cp["cases"]))


def check_rfc6979(V):
    """RFC 6979 Appendix A.2.6 known answers (P-384 with SHA-384), so that sign_raw and verify_raw meet a published
    value rather than only this file's own signatures."""
    a = V["rfc6979_a_2_6"]
    key = ec.derive_private_key(int(a["x"], 16), P384)
    numbers = key.public_key().public_numbers()
    check((numbers.x, numbers.y) == (int(a["ux"], 16), int(a["uy"], 16)), "rfc6979_a_2_6: (Ux, Uy) is not x's public key")
    for c in a["cases"]:
        msg, raw = c["message"].encode(), bytes.fromhex(c["r"]) + bytes.fromhex(c["s"])
        check(len(raw) == 2 * HALF and c["signature"] == b64(raw), f"rfc6979_a_2_6 {c['message']}: signature is not r||s")
        check(verify_raw(key.public_key(), msg, raw), f"rfc6979_a_2_6 {c['message']}: verify_raw rejects the RFC's signature")
        check(sign_raw(key, msg) == raw, f"rfc6979_a_2_6 {c['message']}: sign_raw does not give the RFC's r and s")
    print("rfc6979 A.2.6 cases:", len(a["cases"]))


OID_EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")  # 1.2.840.10045.2.1
OID_RSA_ENCRYPTION = bytes.fromhex("06092a864886f70d010101")  # 1.2.840.113549.1.1.1 (RFC 3279 §2.3.1)
OID_SHA384_RSA = bytes.fromhex("06092a864886f70d01010c")  # 1.2.840.113549.1.1.12 (RFC 4055 §5)
OID_P256 = bytes.fromhex("06082a8648ce3d030107")  # 1.2.840.10045.3.1.7
OID_P384 = bytes.fromhex("06052b81040022")  # 1.3.132.0.34, secp384r1 (RFC 5480 §2.1.1.1)
OID_PRIME_FIELD = bytes.fromhex("06072a8648ce3d0101")  # 1.2.840.10045.1.1 (RFC 3279 §2.3.5)
OID_ECDSA_SHA256 = bytes.fromhex("06082a8648ce3d040302")  # 1.2.840.10045.4.3.2
OID_ECDSA_SHA384 = bytes.fromhex("06082a8648ce3d040303")  # 1.2.840.10045.4.3.3
OID_EXTENSION_REQUEST = bytes.fromhex("06092a864886f70d01090e")  # 1.2.840.113549.1.9.14
OID_ENROLLMENT_URL = bytes.fromhex("060a2b0601040181fd590101")  # 1.3.6.1.4.1.32473.1.1 (section 4)
DIGESTS = {OID_ECDSA_SHA256: hashes.SHA256, OID_ECDSA_SHA384: hashes.SHA384, OID_SHA384_RSA: hashes.SHA384}
P384_P = 2**384 - 2**128 - 2**96 + 2**32 - 1  # SEC 2 §2.5.1
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
CSR_ENROLLMENT_URL = "https://example.test/dvls"
# The csr entries generated from seeded keys: curve, key encoding in the SubjectPublicKeyInfo, signature algorithm,
# whether the signature's last byte is altered, and the section 4 CSR rules the entry fails. cryptography's CSR
# builder emits the named-curve and RSA entries; build_csr emits the others, which that builder cannot.
CSR_GENERATED = {
    "valid": (P384, "named", OID_ECDSA_SHA384, False, []),
    "bad_self_signature": (P384, "named", OID_ECDSA_SHA384, True, ["self-signature"]),
    "ecdsa_with_sha256": (P384, "named", OID_ECDSA_SHA256, False, ["signature algorithm"]),
    "p256_key": (P256, "named", OID_ECDSA_SHA256, False, ["key", "signature algorithm"]),
    "p256_key_ecdsa_with_sha384": (P256, "named", OID_ECDSA_SHA384, False, ["key"]),
    "explicit_curve_parameters": (P384, "explicit", OID_ECDSA_SHA384, False, ["key"]),
    "compressed_point": (P384, "compressed", OID_ECDSA_SHA384, False, ["key"]),
    "rsa_key": ("rsa", "rsa", OID_SHA384_RSA, False, ["key", "signature algorithm"]),
}
PINNED_CSR = "valid_with_empty_extension_request"


def int_der(n):
    return der(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def p384_explicit_parameters():
    """P-384 as RFC 3279 §2.3.5 specifiedCurve ECParameters: version 1, prime field, a = p - 3, b, base point,
    order and cofactor 1 (SEC 2 §2.5.1), the form section 4 refuses in favor of the named curve."""
    g = ec.derive_private_key(1, P384).public_key()
    x, y = g.public_numbers().x, g.public_numbers().y
    check(y * y % P384_P == (x ** 3 - 3 * x + P384_B) % P384_P, "P-384 b: the base point is not on the curve")
    minus_g = ec.derive_private_key(P384_ORDER - 1, P384).public_key().public_numbers()
    check((minus_g.x, minus_g.y) == (x, P384_P - y), "P-384 order: (n - 1)G != -G")
    field = der(0x30, OID_PRIME_FIELD + int_der(P384_P))
    curve = der(0x30, der(0x04, (P384_P - 3).to_bytes(48, "big")) + der(0x04, P384_B.to_bytes(48, "big")))
    return der(0x30, int_der(1) + field + curve + der(0x04, sec1(g)) + int_der(P384_ORDER) + int_der(1))


def der_read(buf, i=0):
    """The DER element at buf[i]: (tag, content, end). Single-byte tags, definite minimal lengths."""
    if i + 2 > len(buf):
        raise ValueError("truncated")
    tag, n, j = buf[i], buf[i + 1], i + 2
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte tag")
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or j + k > len(buf) or buf[j] == 0:
            raise ValueError("bad length")
        n, j = int.from_bytes(buf[j:j + k], "big"), j + k
        if n < 0x80:
            raise ValueError("non-minimal length")
    if j + n > len(buf):
        raise ValueError("truncated")
    return tag, buf[j:j + n], j + n


def der_items(content):
    """The elements of a constructed value: [(tag, content, raw TLV)]."""
    out, i = [], 0
    while i < len(content):
        tag, c, end = der_read(content, i)
        out.append((tag, c, content[i:end]))
        i = end
    return out


def der(tag, content):
    n = len(content)
    length = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + content


def parse_csr(data):
    """RFC 2986 CertificationRequest, parsed here rather than through a library's view of it."""
    tag, body, end = der_read(data)
    parts = der_items(body)
    if tag != 0x30 or end != len(data) or [t for t, _, _ in parts] != [0x30, 0x30, 0x03]:
        raise ValueError("not SEQUENCE { info, algorithm, BIT STRING }")
    (_, info, info_der), (_, alg, _), (_, sig, _) = parts
    fields = der_items(info)
    if [t for t, _, _ in fields[:3]] != [0x02, 0x30, 0x30]:
        raise ValueError("CertificationRequestInfo is not { version, subject, subjectPKInfo, ... }")
    spki = der_items(fields[2][1])
    if [t for t, _, _ in spki] != [0x30, 0x03] or spki[1][1][:1] != b"\x00" or sig[:1] != b"\x00":
        raise ValueError("SubjectPublicKeyInfo or signature BIT STRING")
    return {"info_der": info_der, "key_alg": [raw for _, _, raw in der_items(spki[0][1])], "point": spki[1][1][1:], "spki": fields[2][2],
            "alg": [raw for _, _, raw in der_items(alg)], "signature": sig[1:], "attributes": fields[3:]}


def requested_url(attributes):
    """The IA5String value of the enrollment URL extension that the CSR's extensionRequest holds (section 4), or None."""
    try:
        for tag, content, _ in attributes:
            for _, attribute, _ in der_items(content) if tag == 0xA0 else []:
                (_, _, oid), (_, values, _) = der_items(attribute)
                for _, extensions, _ in der_items(values) if oid == OID_EXTENSION_REQUEST else []:
                    for _, extension, _ in der_items(extensions):
                        parts = der_items(extension)
                        value = der_items(parts[-1][1]) if parts[0][2] == OID_ENROLLMENT_URL else []
                        if len(value) == 1 and value[0][0] == 0x16:
                            return value[0][1].decode("ascii")
    except (ValueError, IndexError, UnicodeDecodeError):
        pass
    return None


def url_extension_request(url):
    """The [0] attributes holding one extensionRequest with only the non-critical enrollment URL extension (section 4)."""
    extension = der(0x30, OID_ENROLLMENT_URL + der(0x04, der(0x16, url.encode("ascii"))))
    return der(0xA0, der(0x30, OID_EXTENSION_REQUEST + der(0x31, der(0x30, extension))))


def csr_key(name):
    """The test key of csr entry `name` and its seed: seeded_key on its curve, or rsa_test_key."""
    seed = f"agent-identity test vector csr.{name}"
    curve = CSR_GENERATED.get(name, (P384,))[0]
    return (rsa_test_key(seed) if curve == "rsa" else seeded_key(seed, curve)), seed


def is_probable_prime(n):
    """Miller-Rabin with the first 24 primes as bases, after trial division by them."""
    bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89]
    if any(n % b == 0 for b in bases):
        return n in bases
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def seeded_prime(seed):
    """The first probable prime p with gcd(65537, p - 1) = 1, counting up by 2 from the first 1024 bits of
    SHA-384(seed || 0x00) || SHA-384(seed || 0x01) || SHA-384(seed || 0x02) with the top two bits and lowest bit set."""
    stream = b"".join(hashlib.sha384(seed.encode() + bytes([i])).digest() for i in range(3))
    p = int.from_bytes(stream[:128], "big") | (3 << 1022) | 1
    while not (is_probable_prime(p) and math.gcd(65537, p - 1) == 1):
        p += 2
    return p


@functools.lru_cache(maxsize=None)
def rsa_test_key(seed):
    """The RSA 2048 test key for `seed`: e = 65537, p = seeded_prime(seed + "/p"), q = seeded_prime(seed + "/q")."""
    p, q, e = seeded_prime(seed + "/p"), seeded_prime(seed + "/q"), 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                 rsa.RSAPublicNumbers(e, p * q)).private_key()


def key_point(key, form):
    """The SEC 1 point a CSR's SubjectPublicKeyInfo carries for `key` in `form`."""
    compressed = serialization.PublicFormat.CompressedPoint
    return key.public_key().public_bytes(serialization.Encoding.X962, compressed) if form == "compressed" else sec1(key.public_key())


def empty_extension_request():
    return der(0xA0, der(0x30, OID_EXTENSION_REQUEST + der(0x31, der(0x30, b""))))


def generated_csr(name):
    """csr entry `name` without its description, encoded with RFC 6979 nonces (PKCS #1 v1.5 for RSA) by
    cryptography's CSR builder for a named-curve or RSA key, by build_csr otherwise. PINNED_CSR holds an empty
    extensionRequest, which that builder cannot emit."""
    key, _ = csr_key(name)
    if name == PINNED_CSR:
        # Section 4: renewal ignores the attributes; enrollment finds no enrollment URL in them.
        return {"csr": b64(build_csr(key, attributes=empty_extension_request())), "public_key_sec1": b64(sec1(key.public_key())),
                "expected": "ok", "expected_at": {"enroll": "token_url_mismatch", "renew": "ok"}}
    curve, form, alg, corrupt, failing = CSR_GENERATED[name]
    if form in ("named", "rsa"):
        options = {} if form == "rsa" else {"ecdsa_deterministic": True}
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ignored")]))
               .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.32473.1.1"),
                                                         der(0x16, CSR_ENROLLMENT_URL.encode("ascii"))), critical=False)
               .sign(key, DIGESTS[alg](), **options)
               .public_bytes(serialization.Encoding.DER))
        if corrupt:
            csr = csr[:-1] + bytes([csr[-1] ^ 1])
    else:
        csr = build_csr(key, alg=alg, key_form=form, corrupt=corrupt)
    expected = "invalid_request" if failing else "ok"
    entry = {"enrollment_url": CSR_ENROLLMENT_URL}
    if name == "valid":
        entry["private_key_pkcs8"] = b64(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
    entry["csr"] = b64(csr)
    if form != "rsa":
        entry["public_key_sec1"] = b64(key_point(key, form))
    # A generated entry names its enrollment URL, so section 2.1 gives the CSR checks' outcome at both endpoints.
    entry.update(expected=expected, expected_at={"enroll": expected, "renew": expected})
    return entry


def verifies(pub, alg, signature, data):
    """Whether `signature` over `data` verifies under `pub` with the CSR signature algorithm `alg` (its AlgorithmIdentifier items)."""
    digest = DIGESTS.get(alg[0]) if alg and alg[1:] in ([], [b"\x05\x00"]) else None
    try:
        if digest and alg[0] == OID_SHA384_RSA and isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, padding.PKCS1v15(), digest())
        elif digest and alg[0] != OID_SHA384_RSA and isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, data, ec.ECDSA(digest()))
        else:
            return False
        return True
    except (InvalidSignature, ValueError):
        return False


def check_csr_entry(name, e):
    """Sections 2.1 and 4 server rules for one csr entry, plus its shape; returns the problems found."""
    found = []
    deterministic = None
    def need(cond, msg):
        if not cond:
            found.append(f"csr {name}: {msg}")
        return cond
    data = base64.b64decode(e["csr"])
    try:
        f = parse_csr(data)
    except ValueError as err:
        need(e["expected"] != "ok", f"unparseable ({err}), but expected {e['expected']}")
        return found, deterministic
    point, key_alg = f["point"], f["key_alg"]
    is_ec = key_alg[:1] == [OID_EC_PUBLIC_KEY]
    # The key to check the self-signature with, whatever form its parameters take.
    if is_ec:
        curve = {OID_P256: P256, OID_P384: P384, p384_explicit_parameters(): P384}.get(key_alg[1] if len(key_alg) == 2 else None)
        try:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, point) if curve else None
        except ValueError:
            pub = None
    else:
        try:
            pub = serialization.load_der_public_key(f["spki"])
        except ValueError:
            pub = None
    # Section 4: id-ecPublicKey with the named curve secp384r1 and an uncompressed point; ecdsa-with-SHA384,
    # parameters absent (RFC 5758 §3.2).
    rules = {"key": key_alg == [OID_EC_PUBLIC_KEY, OID_P384] and pub is not None and len(point) == 97 and point[0] == 4,
             "self-signature": verifies(pub, f["alg"], f["signature"], f["info_der"]),
             "signature algorithm": f["alg"] == [OID_ECDSA_SHA384]}
    failing = [r for r, ok in rules.items() if not ok]
    url = requested_url(f["attributes"])
    named = url is not None and url == e.get("enrollment_url")
    # Section 2.1 orders invalid_request before token_url_mismatch at enrollment; renewal ignores the URL (section 4).
    outcome = {"enroll": "invalid_request" if failing else "ok" if named else "token_url_mismatch",
               "renew": "invalid_request" if failing else "ok"}
    need(outcome["renew"] == e["expected"], f"section 4 gives {outcome['renew']}, expected {e['expected']}: rules failing {failing}")
    need(outcome == e.get("expected_at"), f"sections 2.1 and 4 give {outcome}, expected_at {e.get('expected_at')}: "
         f"rules failing {failing}, enrollment_url {'named' if named else 'not named'} (CSR requests {url!r})")
    need(name in CSR_GENERATED or name == PINNED_CSR, "not a generated or pinned entry")
    stated = CSR_GENERATED[name][4] if name in CSR_GENERATED else []
    if e["expected"] != "ok":
        need(failing == stated and named, f"rules failing {failing}, enrollment_url {'named' if named else 'not named'}, "
             f"want only its stated reasons {stated}")
    if is_ec:
        need(base64.b64decode(e.get("public_key_sec1", "")) == point, "public_key_sec1 is not the CSR key")
    else:
        need("public_key_sec1" not in e, "public_key_sec1 for a key that is not an EC key")
    attrs = f["attributes"]
    key, seed = csr_key(name)
    derivation = (f"the RSA key rsa_test_key({seed!r})" if isinstance(key, rsa.RSAPrivateKey) else
                  f"d = {'SHA-256' if isinstance(key.curve, ec.SECP256R1) else 'SHA-384'}({seed!r}) mod n")
    if name == PINNED_CSR:
        try:
            attr = der_items(attrs[0][1]) if len(attrs) == 1 and attrs[0][0] == 0xA0 else []
            fields = der_items(attr[0][1]) if len(attr) == 1 and attr[0][0] == 0x30 else []
            values = der_items(fields[1][1]) if len(fields) == 2 and fields[1][0] == 0x31 else []
        except ValueError:
            fields = values = []
        need(len(fields) == 2 and fields[0][2] == OID_EXTENSION_REQUEST and len(values) == 1 and values[0][2] == b"\x30\x00",
             "the only attribute is not extensionRequest with an empty Extensions SEQUENCE")
        need(data == build_csr(key, attributes=empty_extension_request()),
             f"not what build_csr emits for {derivation} with an empty extensionRequest")
        return found, deterministic
    want = url_extension_request(e["enrollment_url"]) if need("enrollment_url" in e, "no enrollment_url") else None
    need(len(attrs) == 1 and attrs[0][2] == want and f["info_der"].endswith(want),
         "attributes are not one extensionRequest holding only the non-critical enrollment URL extension naming "
         f"enrollment_url: CertificationRequestInfo ends with {attrs[-1][2].hex() if attrs else 'no [0] attributes field'} (section 4)")
    need("private_key_pkcs8" in e or name != "valid", "no PKCS#8 key stored for csr.valid")
    if "private_key_pkcs8" in e:
        stored = serialization.load_der_private_key(base64.b64decode(e["private_key_pkcs8"]), None)
        need(isinstance(stored, ec.EllipticCurvePrivateKey) and isinstance(key, ec.EllipticCurvePrivateKey)
             and stored.curve.name == key.curve.name and stored.private_numbers().private_value == key.private_numbers().private_value,
             f"private_key_pkcs8 is not {derivation}")
    same_key = pub is not None and type(pub.public_numbers()) is type(key.public_key().public_numbers()) \
        and pub.public_numbers() == key.public_key().public_numbers()
    digest = DIGESTS.get(f["alg"][0]) if f["alg"] else None
    if need(same_key, f"the CSR key is not {derivation}") and digest is not None:
        if isinstance(key, rsa.RSAPrivateKey):
            signature = key.sign(f["info_der"], padding.PKCS1v15(), digest())
        else:
            signature = key.sign(f["info_der"], ec.ECDSA(digest(), deterministic_signing=True))
        if "self-signature" in stated:
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        deterministic = f["signature"] == signature
        need(deterministic, "signature is not the deterministic signature (RFC 6979, or PKCS #1 v1.5 for RSA)"
             + (" with its last byte altered" if "self-signature" in stated else ""))
    return found, deterministic


def check_csr(V):
    for name, e in V["csr"].items():
        found, deterministic = check_csr_entry(name, e)
        problems.extend(found)
        if deterministic is not None:
            det["total"] += 1
            det["ok"] += deterministic
    for name in [*CSR_GENERATED, PINNED_CSR]:
        e = V["csr"].get(name, {})
        for field, value in generated_csr(name).items():
            check(e.get(field) == value, f"csr {name}: {field} is not what its generator emits")
    print("csr cases:", len(V["csr"]))


# ---------------------------------------------------------------------------- self-test

def mutate(case, label, changes):
    m = json.loads(json.dumps(case))
    m["name"] = f"{case['name']} / {label}"
    for k, v in changes.items():
        if v is None:
            m["headers"].pop(k, None)
        else:
            m["headers"][k] = v
    return m


def resign(m, registry, by_thumb, relax, signer=None):
    """Sign `m` over the base that a verifier bypassing `relax` builds, so that only those rules reject it."""
    keyid = lenient_view(m)[0]
    signer = signer or by_thumb.get(keyid)
    trace = {}
    later = {"tag", "window", "keyid", "revoked", "validity", "digest", "signature"}  # never change the base
    evaluate(m, registry, set(), relax=frozenset(relax) | later, keys={keyid: signer and signer["public"]}, trace=trace)
    if check(signer and "base" in trace, f"self-test {m['name']}: no base or key to re-sign with"):
        m["headers"]["signature"] = f"sig=:{b64(sign_raw(signer['private'], trace['base'].encode()))}:"
    return m


def with_pad_bit(text, alphabet=B64_ALPHABET):
    """`text` with its lowest pad bit set, which a lenient decoder ignores."""
    data = text.rstrip("=")
    assert len(data) % 4 in (2, 3), "no pad bits"
    return data[:-1] + alphabet[alphabet.index(data[-1]) | 1] + text[len(data):]


def set_param(si, name, raw):
    return re.sub(rf';{name}=("[^"]*"|[^;,]*)', lambda _: f";{name}={raw}", si, count=1)


def mutations(case, registry, by_thumb):
    """(label, step-1 rule, outcome with that rule bypassed or None, request) built from positive `case`."""
    h = case["headers"]
    si, sg = h["signature-input"], h["signature"]
    sig = sg[len("sig=:"):-1]
    keyid, nonce, _, _ = lenient_view(case)
    signer = by_thumb[keyid]
    tag = OPERATIONS[case["endpoint"]][0]
    other_tag = "renew" if tag == "connect" else "connect"
    other_nonce = b64u(hashlib.sha256(nonce.encode()).digest()[:16])
    other_member = si.replace(f'nonce="{nonce}"', f'nonce="{other_nonce}"')
    raw_nonce = base64.urlsafe_b64decode(nonce + "==")
    created = re.search(r"created=(\d+)", si).group(1)
    expires = re.search(r"expires=(\d+)", si).group(1)
    out = []

    def add(label, rule, changes, resign_relaxing=None, relaxed="ok"):
        m = mutate(case, label, changes)
        out.append((label, rule, relaxed, resign(m, registry, by_thumb, resign_relaxing, signer) if resign_relaxing else m))

    # A 96-byte signature has no padding, so its only non-canonical base64 forms add some.
    add("Signature: excess padding", "b64", {"signature": f"sig=:{sig}==:"})
    add("Signature: repeated label", "dup", {"signature": f"sig=:{b64(bytes(range(96)))}:, {sg}"})
    add("Signature: repeated label, same value", "dup", {"signature": f"{sg}, {sg}"})
    add("Signature-Input: repeated label", "dup", {"signature-input": f"{other_member}, {si}"}, {"dup"})
    add("Signature-Input: repeated label, original first", "dup", {"signature-input": f"{si}, {other_member}"}, {"dup"})
    add("tag repeated", "dup", {"signature-input": f'{si};tag="{tag}"'}, {"dup"})
    add("tag repeated, another tag first", "dup", {"signature-input": si.replace(f'tag="{tag}"', f'tag="{other_tag}";tag="{tag}"')}, {"dup"})
    add("nonce repeated", "dup", {"signature-input": f'{si};nonce="{other_nonce}"'}, {"dup"})
    # keyid is a thumbprint (§1, §6 step 1). A verifier that normalizes keyids would accept the first three;
    # without the check, the last two would draw the terminal identity_unknown that step 1 exists to prevent.
    for label, bad, relaxed in [("keyid padded", keyid + "=", "ok"),
                                ("keyid in the standard alphabet", keyid.replace("-", "+").replace("_", "/"), "ok"),
                                ("keyid with non-zero pad bits", with_pad_bit(keyid, URL_ALPHABET), "ok"),
                                ("keyid truncated", keyid[:-1], "identity_unknown"),
                                ("keyid as a hex digest", base64.urlsafe_b64decode(keyid + "=").hex(), "identity_unknown")]:
        if bad != keyid:
            add(label, "keyid-format", {"signature-input": set_param(si, "keyid", f'"{bad}"')}, {"keyid-format"}, relaxed)
    for label, bad in [("nonce padded", nonce + "=="), ("nonce of 15 bytes", b64u(raw_nonce[:15])),
                       ("nonce of 17 bytes", b64u(raw_nonce + b"\0")), ("nonce empty", ""),
                       ("nonce with non-zero pad bits", with_pad_bit(nonce, URL_ALPHABET)),
                       ("nonce in the standard alphabet", nonce.replace("-", "+").replace("_", "/"))]:
        if bad != nonce:
            add(label, "nonce-format", {"signature-input": set_param(si, "nonce", f'"{bad}"')}, {"nonce-format"})
    # Wrong RFC 8941 types, each accepted by a verifier that ignores types.
    for label, name, raw in [("created as a string", "created", f'"{created}"'), ("expires as a string", "expires", f'"{expires}"'),
                             ("created as a decimal", "created", f"{created}.0"), ("alg as a token", "alg", ALG),
                             ("tag as a token", "tag", tag), ("keyid as a byte sequence", "keyid", f":{b64(keyid.encode())}:"),
                             ("nonce as a token", "nonce", nonce if nonce[0].isalpha() else None)]:
        if raw is not None:
            add(label, "param-type", {"signature-input": set_param(si, name, raw)}, {"param-type"})
    for raw in [";x=1", ";x", f';alg="{ALG}"']:
        add(f"Signature member parameter {raw}", "member-param", {"signature": sg + raw})
    if "content-digest" in OPERATIONS[case["endpoint"]][1]:
        cd = h["content-digest"]
        d = cd[len("sha-256=:"):-1]
        add("Content-Digest: non-zero pad bits", "b64", {"content-digest": f"sha-256=:{with_pad_bit(d)}:"}, {"b64"})
        add("Content-Digest: padding missing", "b64", {"content-digest": f"sha-256=:{d.rstrip('=')}:"}, {"b64"})
        wrong = b64(hashlib.sha256(b"other").digest())
        add("Content-Digest: repeated sha-256 member", "dup", {"content-digest": f"sha-256=:{wrong}:, {cd}"}, {"dup"})
        add("Content-Digest: repeated sha-256 member, same value", "dup", {"content-digest": f"{cd}, {cd}"}, {"dup"})
        add("Content-Digest: missing", "digest-member", {"content-digest": None}, relaxed=None)
        for raw in [";x=1", ";x"]:
            add(f"Content-Digest member parameter {raw}", "digest-param", {"content-digest": cd + raw}, {"digest-param"})
        for raw in [";sf", ';key="sha-256"']:  # RFC 9421 §2.1.1 and §2.1.2 give these a value
            add(f'covered component "content-digest"{raw}', "component-param",
                {"signature-input": si.replace('"content-digest"', f'"content-digest"{raw}', 1)}, {"component-param"})
    # No RFC 9421 parameter applies to @method in a request, so a lenient verifier has no base to accept it with.
    add('covered component "@method";req', "component-param", {"signature-input": si.replace('"@method"', '"@method";req', 1)}, relaxed=None)
    add("Signature-Input trailing comma", "parse", {"signature-input": si + ","}, relaxed=None)
    if "+" in sig or "/" in sig:
        add("Signature in the base64url alphabet", "parse", {"signature": f"sig=:{sig.replace('+', '-').replace('/', '_')}:"}, relaxed=None)
    return out


def unit_tests():
    for text, want in [("", b""), ("AA==", b"\0"), ("AAE=", b"\0\1"), ("AAEC", b"\0\1\2")]:
        check(b64_canonical(text) == want, f"self-test: b64_canonical({text!r})")
    for text, why in [("AB==", "pad bits"), ("AAF=", "pad bits"), ("AA", "padding missing"), ("AAE", "padding missing"),
                      ("AA=", "wrong padding"), ("A===", "wrong padding"), ("AA==AA==", "alphabet"), ("AA-_", "alphabet")]:
        try:
            b64_canonical(text)
            problems.append(f"self-test: b64_canonical accepts {text!r}")
        except ValueError as e:
            check(why in str(e), f"self-test: b64_canonical({text!r}) fails with {e}, want {why}")
    check(b64_lenient("AB") == b"\0" and b64_lenient("AAF") == b"\0\1", "self-test: b64_lenient")
    m = parse_dictionary('a=1, a=2;x;x=?0,  b=("s" tok :AA==:);p=-1.5, c')
    check([k for k, _ in m] == ["a", "a", "b", "c"], "self-test: parser loses a repeated member")
    check(m[1][1][1] == [("x", True), ("x", False)], "self-test: parser loses a repeated parameter")
    check(ser_inner_list(*m[2][1]) == '("s" tok :AA==:);p=-1.5', "self-test: inner list round trip")
    check(parse_dictionary('k="a\\"b\\\\"')[0][1][0] == 'a"b\\', "self-test: string escapes")
    check([k for k, _ in parse_dictionary("a=1,\tb=2 ")] == ["a", "b"], "self-test: OWS around a comma")
    check(is_b64url("AAECAwQFBgcICQoLDA0ODw", 16) and not is_b64url("AAECAwQFBgcICQoLDA0ODx", 16)
          and not is_b64url("AAECAwQFBgcICQoLDA0ODw==", 16) and not is_b64url("AAECAwQFBgcICQoLDA0O", 16), "self-test: is_b64url")
    for bad in ["A=1", "a=1,", "a=1 b=2", "a=(1", 'a="\\x"', "a=:AA", "a=1;", "a=?2", "a=1 ,", "a=(1)x", "a=\u00e9", 'a="\t"', "\ta=1"]:
        try:
            parse_dictionary(bad)
            problems.append(f"self-test: parser accepts {bad!r}")
        except SFError:
            pass


def boundary_tests(V, registry, by_thumb):
    """Validity edges (§6): now == notAfter is unexpired; renew grace ends at notAfter + lifetime."""
    firsts = {}
    for c in V["http_signature"]["cases"]:
        if c["expected"] == "ok":
            firsts.setdefault(c["endpoint"], c)
    n = 0
    for endpoint, case in firsts.items():
        cert = registry[lenient_view(case)[0]]
        na, nb = cert["not_after"], cert["not_before"]
        edges = ([(na, "ok"), (2 * na - nb - 1, "ok"), (2 * na - nb, "certificate_expired")] if endpoint == "renew"
                 else [(na, "ok"), (na + 1, "certificate_expired")])
        for now, want in edges:
            si = re.sub(r"expires=\d+", f"expires={now + 60}", re.sub(r"created=\d+", f"created={now}", case["headers"]["signature-input"]))
            m = mutate(case, f"now={now} (notAfter{now - na:+d})", {"signature-input": si})
            m["now"] = now
            out = evaluate(resign(m, registry, by_thumb, set()), registry, set())
            n += 1
            check(out.code == want and out.step in (None, 4), f"self-test {m['name']} [{cert['name']}]: {fmt(out)}, want {want}")
    return n


def build_csr(key, attributes=None, alg=OID_ECDSA_SHA384, key_form="named", corrupt=False):
    """A PKCS#10 CSR assembled from DER by hand and signed deterministically by `key`; by default it requests
    CSR_ENROLLMENT_URL as section 4 has the agent do. `key_form` is `named` (the curve's OID), `compressed` (the
    named curve with a compressed point) or `explicit` (P-384 as specifiedCurve parameters)."""
    if attributes is None:
        attributes = url_extension_request(CSR_ENROLLMENT_URL)
    if key_form == "explicit":
        parameters = p384_explicit_parameters()
    else:
        parameters = OID_P256 if isinstance(key.curve, ec.SECP256R1) else OID_P384
    spki = der(0x30, der(0x30, OID_EC_PUBLIC_KEY + parameters) + der(0x03, b"\x00" + key_point(key, key_form)))
    subject = der(0x30, der(0x31, der(0x30, bytes.fromhex("0603550403") + der(0x0C, b"ignored"))))
    info = der(0x30, b"\x02\x01\x00" + subject + spki + attributes)
    sig = key.sign(info, ec.ECDSA(DIGESTS[alg](), deterministic_signing=True))
    if corrupt:
        sig = sig[:-1] + bytes([sig[-1] ^ 1])
    return der(0x30, info + der(0x30, alg) + der(0x03, b"\x00" + sig))


def csr_self_test(V):
    """Run the csr checks on the generated entries, which must pass, and on mutations, which each must fail."""
    layout = {name: generated_csr(name) for name in [*CSR_GENERATED, PINNED_CSR]}
    accepted = [p for n, e in layout.items() for p in check_csr_entry(n, e)[0]]
    check(not accepted, f"self-test csr: the generated entries are rejected: {accepted}")
    # Two encoders agree: the DER assembled here by hand is what cryptography's CSR builder emits.
    for name, (_, form, alg, corrupt, _) in CSR_GENERATED.items():
        if form == "named":
            check(b64(build_csr(csr_key(name)[0], alg=alg, corrupt=corrupt)) == layout[name]["csr"],
                  f"self-test csr {name}: the hand-built DER is not what cryptography's CSR builder emits")

    def entry(name, csr, key=None, **changes):
        """layout[name] holding `csr` for `key`, with `changes`; a change to None removes the field."""
        e = dict(layout[name], csr=b64(csr), public_key_sec1=b64(sec1((key or csr_key(name)[0]).public_key())), **changes)
        return {k: v for k, v in e.items() if v is not None}

    def ext_request(extensions):
        return der(0xA0, der(0x30, OID_EXTENSION_REQUEST + der(0x31, der(0x30, extensions))))
    def url_extension(critical=b"", value=der(0x16, CSR_ENROLLMENT_URL.encode("ascii"))):
        return der(0x30, OID_ENROLLMENT_URL + critical + der(0x04, value))
    key_usage = der(0x30, bytes.fromhex("0603551d0f") + der(0x04, bytes.fromhex("03020780")))
    other_attribute = der(0x30, bytes.fromhex("06092a864886f70d010907") + der(0x31, der(0x30, b"")))  # challengePassword OID
    two_attributes = der(0xA0, ext_request(b"")[2:] + other_attribute)
    valid, sha256, bad = csr_key("valid")[0], csr_key("ecdsa_with_sha256")[0], csr_key("bad_self_signature")[0]
    p256, compressed = csr_key("p256_key")[0], csr_key("compressed_point")[0]
    other_url = url_extension_request("https://example.test/other")
    unkeyed = {k: v for k, v in layout["valid"].items() if k != "private_key_pkcs8"}
    layout_problem = "attributes are not one extensionRequest holding only"
    mutations_ = [
        ("valid", "[0] attributes omitted", entry("valid", build_csr(valid, attributes=b"")), layout_problem),
        ("valid", "empty attribute set", entry("valid", build_csr(valid, attributes=b"\xa0\x00")), layout_problem),
        ("valid", "empty extensionRequest", entry("valid", build_csr(valid, attributes=ext_request(b""))), layout_problem),
        ("valid", "URL extension marked critical", entry("valid", build_csr(valid, attributes=ext_request(url_extension(b"\x01\x01\xff")))), layout_problem),
        ("valid", "URL as a UTF8String", entry("valid", build_csr(valid, attributes=ext_request(url_extension(value=der(0x0C, CSR_ENROLLMENT_URL.encode()))))), layout_problem),
        ("valid", "a second requested extension", entry("valid", build_csr(valid, attributes=ext_request(url_extension() + key_usage))), layout_problem),
        ("valid", "another URL", entry("valid", build_csr(valid, attributes=other_url)), "enrollment_url not named"),
        ("valid", "enrollment_url with a trailing slash", entry("valid", build_csr(valid), enrollment_url=CSR_ENROLLMENT_URL + "/"), "enrollment_url not named"),
        ("valid", "no enrollment_url", entry("valid", build_csr(valid), enrollment_url=None), "no enrollment_url"),
        ("valid", "ecdsa-with-SHA256", entry("valid", build_csr(valid, alg=OID_ECDSA_SHA256)), "rules failing ['signature algorithm']"),
        ("valid", "bad self-signature", entry("valid", build_csr(valid, corrupt=True)), "rules failing ['self-signature']"),
        ("valid", "compressed point", entry("valid", build_csr(valid, key_form="compressed")), "rules failing ['key']"),
        ("valid", "explicit curve parameters", entry("valid", build_csr(valid, key_form="explicit")), "rules failing ['key']"),
        ("valid", "a P-256 key", entry("valid", build_csr(p256), p256), "rules failing ['key']"),
        ("valid", "another key", entry("valid", build_csr(sha256), sha256), "is not d = SHA-384"),
        ("valid", "no PKCS#8 key", unkeyed, "no PKCS#8 key stored"),
        ("valid", "expected refused", dict(layout["valid"], expected="invalid_request"), "section 4 gives"),
        ("valid", "no expected_at", {k: v for k, v in layout["valid"].items() if k != "expected_at"}, "sections 2.1 and 4 give"),
        (PINNED_CSR, "expected refused", dict(layout[PINNED_CSR], expected="invalid_request"), "section 4 gives"),
        (PINNED_CSR, "accepted at enrollment", dict(layout[PINNED_CSR], expected_at={"enroll": "ok", "renew": "ok"}), "sections 2.1 and 4 give"),
        (PINNED_CSR, "one extension", entry(PINNED_CSR, build_csr(valid, attributes=ext_request(key_usage)), valid), "the only attribute"),
        (PINNED_CSR, "another attribute type", entry(PINNED_CSR, build_csr(valid, attributes=der(0xA0, other_attribute)), valid), "the only attribute"),
        (PINNED_CSR, "a second attribute", entry(PINNED_CSR, build_csr(valid, attributes=two_attributes), valid), "the only attribute"),
        (PINNED_CSR, "another key", entry(PINNED_CSR, build_csr(valid, attributes=ext_request(b"")), valid), "not what build_csr emits"),
        ("bad_self_signature", "also SHA-256", entry("bad_self_signature", build_csr(bad, alg=OID_ECDSA_SHA256, corrupt=True)), "only its stated reasons"),
        ("bad_self_signature", "without the URL extension", entry("bad_self_signature", build_csr(bad, attributes=b"\xa0\x00", corrupt=True)), "only its stated reasons"),
        ("bad_self_signature", "naming another URL", entry("bad_self_signature", build_csr(bad, attributes=other_url, corrupt=True)), "only its stated reasons"),
        ("bad_self_signature", "intact signature", entry("bad_self_signature", build_csr(bad)), "sections 2.1 and 4 give"),
        ("ecdsa_with_sha256", "bad self-signature instead", entry("ecdsa_with_sha256", build_csr(sha256, corrupt=True)), "only its stated reasons"),
        ("ecdsa_with_sha256", "without the URL extension", entry("ecdsa_with_sha256", build_csr(sha256, attributes=b"\xa0\x00", alg=OID_ECDSA_SHA256)), "only its stated reasons"),
        ("p256_key", "signed with ecdsa-with-SHA384", entry("p256_key", build_csr(p256)), "only its stated reasons"),
        ("compressed_point", "uncompressed", entry("compressed_point", build_csr(compressed)), "sections 2.1 and 4 give"),
        ("rsa_key", "expected accepted", dict(layout["rsa_key"], expected="ok"), "section 4 gives"),
        ("rsa_key", "with a public_key_sec1", dict(layout["rsa_key"], public_key_sec1=layout["valid"]["public_key_sec1"]), "public_key_sec1 for a key"),
    ]
    for name, label, e, want in mutations_:
        found = check_csr_entry(name, e)[0]
        check(any(want in p for p in found), f"self-test csr {name} / {label}: want a problem with {want!r}, got {found}")
    return len(layout), len(mutations_)


def self_test(V, registry, keys):
    unit_tests()
    by_thumb = {k["thumbprint"]: k for k in keys.values()}
    positives = [c for c in V["http_signature"]["cases"] if c["expected"] == "ok"]
    n = isolated = 0
    per_rule = {}
    for case in positives:
        check(evaluate(case, registry, set()).code == "ok", f"self-test: {case['name']} is not ok before mutation")
        for label, rule, relaxed, m in mutations(case, registry, by_thumb):
            n += 1
            per_rule[rule] = per_rule.get(rule, 0) + 1
            out = evaluate(m, registry, set())
            check((out.code, out.step, out.rule) == (SI, 1, rule), f"self-test {m['name']}: {fmt(out)}, want {SI} at step 1 ({rule})")
            if relaxed:
                isolated += 1
                rel = evaluate(m, registry, set(), relax=frozenset({rule}))
                check(rel.code == relaxed and rel.step in (None, 4), f"self-test {m['name']}: with {rule} bypassed {fmt(rel)}, want {relaxed}")
        # Control: legal RFC 8941 whitespace changes nothing, since @signature-params is re-serialized.
        si = case["headers"]["signature-input"]
        spaced = si.replace("(", "( ").replace(")", " )").replace('" "', '"  "').replace(";", "; ")
        m, trace = mutate(case, "whitespace", {"signature-input": spaced}), {}
        out = evaluate(m, registry, set(), trace=trace)
        check(out.code == "ok" and trace.get("base") == case["signature_base"], f"self-test {m['name']}: {fmt(out)}, want ok and the same base")
    print(f"self-test: {n} step-1 mutations of {len(positives)} positive cases ({isolated} also checked for isolation), "
          f"{len(positives)} whitespace controls")
    print("self-test mutations per rule:", ", ".join(f"{r} {k}" for r, k in sorted(per_rule.items())))
    print(f"self-test validity boundaries: {boundary_tests(V, registry, by_thumb)}")
    print("self-test csr: {} generated or pinned entries accepted, {} mutations rejected".format(*csr_self_test(V)))


# ---------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Recompute the Agent Identity test vectors independently.")
    ap.add_argument("path", nargs="?", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "test-vectors.json"))
    ap.add_argument("--self-test", action="store_true", help="check the evaluator against step-1 mutations of the positive cases")
    ap.add_argument("--table", action="store_true", help="print one row per http_signature case")
    ap.add_argument("--print-csr", action="store_true", help="print the csr entries generated from seeded keys")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.print_csr:
        print(json.dumps({name: generated_csr(name) for name in [*CSR_GENERATED, PINNED_CSR]}, indent=2))
        return
    with open(args.path, encoding="utf-8") as f:
        V = json.load(f)
    registry, keys = check_material(V)
    if args.self_test:
        self_test(V, registry, keys)
    else:
        by_name = check_http(V, registry, keys, args.table)
        check_sequences(V, registry, by_name, args.table)
        check_channel_proof(V, keys, by_name)
        check_csr(V)
        check_rfc6979(V)
        print(f"deterministic RFC 6979 reproduced: {det['ok']}/{det['total']}")
    for n in notes:
        print("note:", n)
    print("PROBLEMS:" if problems else "ALL CHECKS PASSED")
    for p in problems:
        print(" -", p)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()

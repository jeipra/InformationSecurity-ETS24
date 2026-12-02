import hashlib
import hmac
import io
import math
import re
import secrets
import struct
from datetime import datetime, timezone

from Crypto.PublicKey import RSA
from pdf_cms import build_cms, parse_cms
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject, DictionaryObject, IndirectObject, NameObject, NumberObject,
)


SUBFILTER = b"/adbe.pkcs7.detached"
BLOB_MAGIC = b"ETS1"
CONTENTS_HEX_LEN = 32768  # 16 KiB for DER CMS and certificate
MIN_KEY_BITS = 2048
BYTERANGE_PLACEHOLDER = b"[0 0000000000 0000000000 0000000000]"

# DER prefix of DigestInfo for SHA-256 (RFC 8017, section 9.2, note 1)
_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")

_BYTERANGE_RE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")
_HEX_RE = re.compile(rb"[0-9A-Fa-f]*")
_STARTXREF_RE = re.compile(rb"startxref\s+(\d+)\s+%%EOF\s*$")
_M_RE = re.compile(rb"/M\s*\(D:(\d{14})Z\)")


class PDFSignError(ValueError):
    """Raised with a human-readable message when signing cannot continue."""


# 1. Keys
def _load_key(pem, want_private):
    try:
        key = RSA.import_key(pem)
    except (ValueError, IndexError, TypeError):
        raise PDFSignError("Format key tidak valid")
    if want_private and not key.has_private():
        raise PDFSignError("Yang diberikan bukan private key")
    if key.n.bit_length() < MIN_KEY_BITS:
        raise PDFSignError(f"Key terlalu pendek (minimal {MIN_KEY_BITS} bit)")
    return key


def public_key_fingerprint(public_key_pem):
    key = _load_key(public_key_pem, want_private=False)
    return hashlib.sha256(key.publickey().export_key(format="DER")).hexdigest()


def keys_match(private_key_pem, public_key_pem):
    priv = _load_key(private_key_pem, want_private=True)
    pub = _load_key(public_key_pem, want_private=False)
    return int(priv.n) == int(pub.n) and int(priv.e) == int(pub.e)

# 2. RSASSA-PKCS1-v1_5 with SHA-256, written out
def _emsa_pkcs1_v15(digest, em_len):
    """EMSA-PKCS1-v1_5 encoding: 00 01 FF..FF 00 || DigestInfo || digest."""
    t = _SHA256_DIGESTINFO + digest
    if em_len < len(t) + 11:
        raise PDFSignError("Key terlalu pendek untuk SHA-256")
    return b"\x00\x01" + b"\xff" * (em_len - len(t) - 3) + b"\x00" + t

def rsa_sign_digest(private_key, digest):
    n, e, d = int(private_key.n), int(private_key.e), int(private_key.d)
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(_emsa_pkcs1_v15(digest, k), "big")

    while True:
        r = secrets.randbelow(n - 2) + 2
        if math.gcd(r, n) == 1:
            break
    s = (pow((m * pow(r, e, n)) % n, d, n) * pow(r, -1, n)) % n

    if pow(s, e, n) != m:
        raise PDFSignError("Kesalahan komputasi RSA terdeteksi, tanda tangan dibatalkan")
    return s.to_bytes(k, "big")

def rsa_verify_digest(public_key, digest, signature):
    n, e = int(public_key.n), int(public_key.e)
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    return hmac.compare_digest(em, _emsa_pkcs1_v15(digest, k))



# 3. Embedding the signature into the PDF
def _serialize(obj):
    buf = io.BytesIO()
    obj.write_to_stream(buf)
    return buf.getvalue()


def _pdf_text_string(text):
    """A PDF text string as UTF-16BE hex, so any username is safe to embed."""
    return b"<FEFF" + text.encode("utf-16-be").hex().upper().encode() + b">"


def _copy_dict(d):
    new = DictionaryObject()
    for k, v in dict.items(d):   # raw values: references stay references
        new[NameObject(k)] = v
    return new


def has_signature(pdf_bytes):
    return b"/ByteRange" in pdf_bytes


def _normalize(pdf_bytes):
    if has_signature(pdf_bytes):
        raise PDFSignError("PDF already signed.")
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
        if reader.is_encrypted:
            raise PDFSignError("PDF is encrypted, cannot sign")
        if len(reader.pages) == 0:
            raise PDFSignError("PDF does not have any pages")
        writer = PdfWriter(clone_from=reader)
        out = io.BytesIO()
        writer.write(out)
    except PDFSignError:
        raise
    except Exception:
        raise PDFSignError("PDF broken or not recognized")
    data = out.getvalue()
    return data if data.endswith(b"\n") else data + b"\n"


def sign_pdf(pdf_bytes, private_key_pem, signer_name):
    key = _load_key(private_key_pem, want_private=True)
    fingerprint = hashlib.sha256(key.publickey().export_key(format="DER")).digest()

    base = _normalize(pdf_bytes)
    base_len = len(base)

    reader = PdfReader(io.BytesIO(base))
    trailer = reader.trailer
    size = int(trailer["/Size"])
    root_ref = trailer.raw_get("/Root")
    root = trailer["/Root"]
    page = reader.pages[0]
    page_ref = page.indirect_reference

    m = _STARTXREF_RE.search(base[-1024:])
    if not m:
        raise PDFSignError("Struktur PDF tidak dikenali")
    prev_xref = int(m.group(1))

    widget_num, sig_num = size, size + 1

    # Page: same dictionary, plus the new signature field in /Annots.
    new_page = _copy_dict(page)
    annots = page.get("/Annots")
    annots = ArrayObject(list(annots)) if annots is not None else ArrayObject()
    annots.append(IndirectObject(widget_num, 0, reader))
    new_page[NameObject("/Annots")] = annots

    # Catalog: same dictionary, /AcroForm lists the field and sets SigFlags.
    new_root = _copy_dict(root)
    old_form = root.get("/AcroForm")
    new_form = _copy_dict(old_form) if old_form is not None else DictionaryObject()
    fields = new_form.get("/Fields")
    fields = ArrayObject(list(fields)) if fields is not None else ArrayObject()
    fields.append(IndirectObject(widget_num, 0, reader))
    new_form[NameObject("/Fields")] = fields
    new_form[NameObject("/SigFlags")] = NumberObject(3)   # signatures exist + append-only
    new_root[NameObject("/AcroForm")] = new_form

    signed_at = datetime.now(timezone.utc)
    sig_dict = (
        b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter " + SUBFILTER
        + b" /Name " + _pdf_text_string(signer_name)
        + b" /M (D:" + signed_at.strftime("%Y%m%d%H%M%S").encode() + b"Z)"
        + b" /Reason " + _pdf_text_string("Document signed by its owner")
        + b" /ByteRange " + BYTERANGE_PLACEHOLDER
        + b" /Contents <" + b"0" * CONTENTS_HEX_LEN + b"> >>"
    )
    widget = (
        b"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /F 132"
        b" /Rect [0 0 0 0] /V %d 0 R /P %d %d R >>"
        % (sig_num, page_ref.idnum, page_ref.generation)
    )

    update = io.BytesIO()
    offsets = {}

    def add_object(num, gen, content):
        offsets[num] = base_len + update.tell()
        update.write(b"%d %d obj\n" % (num, gen) + content + b"\nendobj\n")

    add_object(page_ref.idnum, page_ref.generation, _serialize(new_page))
    add_object(root_ref.idnum, root_ref.generation, _serialize(new_root))
    add_object(widget_num, 0, widget)
    add_object(sig_num, 0, sig_dict)

    xref_offset = base_len + update.tell()
    update.write(b"xref\n")
    for num in sorted(offsets):
        gen = page_ref.generation if num == page_ref.idnum else (
            root_ref.generation if num == root_ref.idnum else 0)
        update.write(b"%d 1\n" % num)
        update.write(b"%010d %05d n \n" % (offsets[num], gen))

    trailer_parts = [
        b"/Size %d" % (size + 2),
        b"/Root %d %d R" % (root_ref.idnum, root_ref.generation),
        b"/Prev %d" % prev_xref,
    ]
    info_ref = trailer.raw_get("/Info") if "/Info" in trailer else None
    if isinstance(info_ref, IndirectObject):
        trailer_parts.append(b"/Info %d %d R" % (info_ref.idnum, info_ref.generation))
    if "/ID" in trailer:
        trailer_parts.append(b"/ID " + _serialize(trailer["/ID"]))
    update.write(b"trailer\n<< " + b" ".join(trailer_parts) + b" >>\n")
    update.write(b"startxref\n%d\n%%%%EOF\n" % xref_offset)

    full = bytearray(base + update.getvalue())

    # Locate the /Contents hex string and fill in the real /ByteRange.
    br_pos = full.rindex(b"/ByteRange ") + len(b"/ByteRange ")
    c_open = full.index(b"/Contents <", br_pos) + len(b"/Contents ")
    c_close = c_open + 1 + CONTENTS_HEX_LEN + 1            # one past the '>'
    byte_range = (0, c_open, c_close, len(full) - c_close)
    full[br_pos:br_pos + len(BYTERANGE_PLACEHOLDER)] = (
        b"[%d %010d %010d %010d]" % byte_range
    )

    # Hash everything except the Contents string, then sign the hash.
    digest = hashlib.sha256(bytes(full[:c_open]) + bytes(full[c_close:])).digest()
    blob = build_cms(key, digest, signer_name, rsa_sign_digest)
    hex_blob = blob.hex().upper().encode()
    if len(hex_blob) > CONTENTS_HEX_LEN:
        raise PDFSignError("Tanda tangan terlalu besar untuk ruang yang disediakan")
    full[c_open + 1:c_open + 1 + len(hex_blob)] = hex_blob

    return bytes(full), {
        "doc_sha256": digest.hex(),
        "fingerprint": fingerprint.hex(),
        "signed_at": signed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

# 4. Verification
def _check_one(pdf, match, lookup_key):
    """Verify one /ByteRange. Returns a result dict; never raises."""
    result = {"valid": False, "status": "invalid", "signer": None,
              "fingerprint": None, "signed_at": None, "doc_sha256": None,
              "reason": ""}

    def fail(status, reason):
        result["status"], result["reason"] = status, reason
        return result

    a, b, c, d = (int(g) for g in match.groups())
    total = len(pdf)

    # 1. The ranges must cover the whole file except one gap.
    if a != 0 or not (0 < b < c <= total) or c + d != total:
        return fail("modified",
                    "ByteRange tidak menutupi seluruh file: ada data yang "
                    "ditambah atau dihapus setelah penandatanganan")

    # 2. The gap must be exactly a hex string introduced by /Contents.
    gap = pdf[b:c]
    if not (gap[:1] == b"<" and gap[-1:] == b">" and _HEX_RE.fullmatch(gap[1:-1])
            and len(gap) % 2 == 0):
        return fail("malformed", "Bagian /Contents bukan hex string yang valid")
    if not re.search(rb"/Contents\s*$", pdf[max(0, b - 32):b]):
        return fail("malformed", "Celah ByteRange bukan milik /Contents")

    # 3. Parse the blob and make sure nothing is hidden in the padding.
    try:
        raw = bytes.fromhex(gap[1:-1].decode())
    except ValueError:
        return fail("malformed", "Isi /Contents rusak")
    if raw.startswith(BLOB_MAGIC):
        if len(raw) < 38 or raw[:4] != BLOB_MAGIC:
            return fail("malformed", "Format tanda tangan tidak dikenali")
        fingerprint = raw[4:36].hex()
        (sig_len,) = struct.unpack(">H", raw[36:38])
        signature = raw[38:38 + sig_len]
        if len(signature) != sig_len or raw[38 + sig_len:].strip(b"\x00"):
            return fail("malformed", "Isi /Contents rusak atau berisi data tersembunyi")
    else:
        try:
            fingerprint, signature = parse_cms(raw)
        except Exception:
            return fail("malformed", "Format CMS tidak valid atau tidak didukung")
    result["fingerprint"] = fingerprint

    m = _M_RE.search(pdf[max(0, match.start() - 400):match.start()])
    if m:
        t = m.group(1).decode()
        result["signed_at"] = f"{t[:4]}-{t[4:6]}-{t[6:8]}T{t[8:10]}:{t[10:12]}:{t[12:14]}Z"

    # 4. Re-hash the signed ranges ourselves.
    digest = hashlib.sha256(pdf[:b] + pdf[c:]).digest()
    result["doc_sha256"] = digest.hex()

    # 5. Find the REGISTERED key for this fingerprint. A key carried inside
    #    the PDF is never trusted.
    found = lookup_key(fingerprint)
    if not found:
        return fail("unknown_signer",
                    "Penanda tangan tidak terdaftar di sistem ini")
    signer, public_pem = found
    try:
        public_key = _load_key(public_pem, want_private=False)
    except PDFSignError:
        return fail("malformed", "Public key terdaftar tidak valid")
    result["signer"] = signer

    if not rsa_verify_digest(public_key, digest, signature):
        return fail("modified",
                    "Tanda tangan tidak cocok: isi dokumen berubah setelah "
                    "ditandatangani atau tanda tangan dipalsukan")

    result.update(valid=True, status="valid",
                  reason="Dokumen utuh dan ditandatangani oleh pemilik key terdaftar")
    return result

def verify_pdf(pdf_bytes, lookup_key):
    results = [_check_one(pdf_bytes, m, lookup_key)
               for m in _BYTERANGE_RE.finditer(pdf_bytes)]
    if not results:
        return {"valid": False, "signatures": [],
                "reason": "PDF ini tidak memiliki tanda tangan"}
    return {"valid": all(r["valid"] for r in results), "signatures": results}

import os
import base64
import binascii
import bcrypt
from flask import Flask, request, session, jsonify, send_file
from db import get_conn, init_db

import uuid
from functools import wraps
from io import BytesIO
from werkzeug.utils import secure_filename
from crypto_core import (
    encrypt_file, decrypt_file, decrypt_file_with_key, get_key_material,
    generate_rsa_keypair, wrap_key_material, unwrap_key_material,
    load_master_key, seal_key, open_key, key_fingerprint,
    generate_symmetric_key, encrypt_file_with_key, decrypt_shared_file,
)
from pdf_sign import (
    sign_pdf, verify_pdf, public_key_fingerprint, keys_match, PDFSignError,
)
import sqlite3

import json

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "ganti-ini-saat-deploy")
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024














os.makedirs("storage", exist_ok=True)
os.makedirs("tmp", exist_ok=True)
init_db()


@app.get("/")
def index():
    return app.send_static_file("index.html")


ALGOS = [("AES", "OFB"), ("DES", "OFB"), ("RC4", "NONE")]
KINDS = {"KTM", "DOCUMENT", "VIDEO"}


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify(error="Silakan login dulu"), 401
        return f(*args, **kwargs)
    return wrapper


def password_is_valid(user_id, password):
    with get_conn() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return bool(row) and bcrypt.checkpw(password.encode("utf-8"), row["password_hash"])


def save_encrypted(user_id, kind, original_name, src_path, password):
    token = uuid.uuid4().hex
    enc_paths = []
    try:
        for algo, mode in ALGOS:
            out = os.path.join("storage", f"{token}.{algo.lower()}.enc")
            encrypt_file(src_path, out, password, algo, mode)
            enc_paths.append((algo, mode, out))

        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO items (user_id, kind, original_name) VALUES (?, ?, ?)",
                (user_id, kind, original_name),
            )
            item_id = cur.lastrowid
            conn.executemany(
                "INSERT INTO item_copies (item_id, algorithm, mode, enc_path) VALUES (?, ?, ?, ?)",
                [(item_id, a, m, p) for a, m, p in enc_paths],
            )
        return item_id
    except Exception:
        for _, _, p in enc_paths:
            if os.path.exists(p):
                os.remove(p)
        raise

















@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if len(username) < 3 or len(password) < 8:
        return jsonify(error="Username min 3 karakter, password min 8 karakter"), 400

    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    public_pem, private_pem = generate_rsa_keypair()

    with get_conn() as conn:
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, public_key) VALUES (?, ?, ?)",
                (username, pw_hash, public_pem.decode()),
            )
        except Exception:
            return jsonify(error="Username sudah dipakai"), 409

    return jsonify(
        message="Registrasi berhasil",
        private_key=private_pem.decode(),
    ), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    with get_conn() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()

    if not row or not bcrypt.checkpw(password.encode("utf-8"), row["password_hash"]):
        return jsonify(error="Username atau password salah"), 401

    session["user_id"] = row["id"]
    return jsonify(message="Login berhasil")


@app.post("/logout")
def logout():
    session.clear()
    return jsonify(message="Logout berhasil")




@app.post("/upload")
@login_required
def upload():
    kind = (request.form.get("kind") or "").upper()
    password = request.form.get("password") or ""
    file = request.files.get("file")

    if kind not in KINDS or not file or not file.filename:
        return jsonify(error="kind (KTM/DOCUMENT/VIDEO) dan file wajib diisi"), 400
    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    token = uuid.uuid4().hex
    tmp_path = os.path.join("tmp", token)
    file.save(tmp_path)

    # A file that claims to be a PDF must really be one, so it can be signed later.
    if file.filename.lower().endswith(".pdf"):
        with open(tmp_path, "rb") as f:
            is_pdf = f.read(5) == b"%PDF-"
        if not is_pdf:
            os.remove(tmp_path)
            return jsonify(error="File berekstensi .pdf bukan PDF yang valid"), 400

    enc_paths = []
    try:
        for algo, mode in ALGOS:
            out = os.path.join("storage", f"{token}.{algo.lower()}.enc")
            encrypt_file(tmp_path, out, password, algo, mode)
            enc_paths.append((algo, mode, out))

        with get_conn() as conn:
            cur = conn.execute(
                "INSERT INTO items (user_id, kind, original_name) VALUES (?, ?, ?)",
                (session["user_id"], kind, secure_filename(file.filename)),
            )
            item_id = cur.lastrowid
            conn.executemany(
                "INSERT INTO item_copies (item_id, algorithm, mode, enc_path) VALUES (?, ?, ?, ?)",
                [(item_id, a, m, p) for a, m, p in enc_paths],
            )
    except Exception:
        for _, _, p in enc_paths:
            if os.path.exists(p):
                os.remove(p)
        raise
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    return jsonify(message="Upload & enkripsi berhasil", item_id=item_id), 201






@app.post("/download/<int:item_id>/<algo>")
@login_required
def download(item_id, algo):
    algo = algo.upper()
    password = request.form.get("password") or ""

    if algo not in {"AES", "DES", "RC4"}:
        return jsonify(error="Algoritma harus AES, DES, atau RC4"), 400
    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    with get_conn() as conn:
        row = conn.execute(
            """SELECT i.original_name, c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.id = ? AND i.user_id = ? AND c.algorithm = ?""",
            (item_id, session["user_id"], algo),
        ).fetchone()

    if not row:
        return jsonify(error="Data tidak ditemukan"), 404

    out_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        decrypt_file(row["enc_path"], out_path, password)
        with open(out_path, "rb") as f:
            data = f.read()
    except ValueError as e:
        return jsonify(error=str(e)), 400
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)

    return send_file(BytesIO(data), as_attachment=True,
                     download_name=row["original_name"])


@app.post("/share/<int:item_id>/<algo>")
@login_required
def share_key(item_id, algo):
    """
    Wrap one item's symmetric key with a recipient's RSA public key, so the
    owner can hand the result to that user over email, WhatsApp, or any
    other channel without the password or the key ever travelling in the
    clear. This does not store or send anything itself: it just produces
    the ciphertext blob for the owner to copy and deliver by other means.
    """
    algo = algo.upper()
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""
    recipient = (data.get("recipient") or "").strip()

    if algo not in {"AES", "DES", "RC4"}:
        return jsonify(error="Algoritma harus AES, DES, atau RC4"), 400
    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401
    if not recipient:
        return jsonify(error="Username penerima wajib diisi"), 400

    with get_conn() as conn:
        item_row = conn.execute(
            """SELECT c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.id = ? AND i.user_id = ? AND c.algorithm = ?""",
            (item_id, session["user_id"], algo),
        ).fetchone()
        recipient_row = conn.execute(
            "SELECT public_key FROM users WHERE username = ?", (recipient,)
        ).fetchone()

    if not item_row:
        return jsonify(error="Data tidak ditemukan"), 404
    if not recipient_row or not recipient_row["public_key"]:
        return jsonify(error="Penerima tidak ditemukan"), 404

    try:
        key_material = get_key_material(item_row["enc_path"], password)
        wrapped = wrap_key_material(key_material, recipient_row["public_key"].encode())
    except ValueError as e:
        return jsonify(error=str(e)), 400

    return jsonify(wrapped_key=base64.b64encode(wrapped).decode())


@app.post("/unlock-shared/<int:item_id>/<algo>")
@login_required
def unlock_shared(item_id, algo):
    """
    Decrypt an item that belongs to someone else, using a key wrapped for
    the current user with their RSA public key. The wrapped key and the
    item id/algorithm are expected to have arrived separately (email, WA),
    since neither is secret on its own; the private key supplied here is
    never stored, only used for this one request.
    """
    algo = algo.upper()
    wrapped_b64 = request.form.get("wrapped_key") or ""
    private_key_pem = request.form.get("private_key") or ""

    if algo not in {"AES", "DES", "RC4"}:
        return jsonify(error="Algoritma harus AES, DES, atau RC4"), 400
    if not wrapped_b64 or not private_key_pem:
        return jsonify(error="Wrapped key dan private key wajib diisi"), 400

    with get_conn() as conn:
        row = conn.execute(
            """SELECT i.original_name, c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.id = ? AND c.algorithm = ?""",
            (item_id, algo),
        ).fetchone()
    if not row:
        return jsonify(error="Data tidak ditemukan"), 404

    out_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        wrapped = base64.b64decode(wrapped_b64, validate=True)
        key_material = unwrap_key_material(wrapped, private_key_pem.encode())
        decrypt_file_with_key(row["enc_path"], out_path, key_material)
        with open(out_path, "rb") as f:
            data = f.read()
    except (ValueError, binascii.Error):
        return jsonify(error="Private key salah atau wrapped key rusak"), 400
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)

    return send_file(BytesIO(data), as_attachment=True,
                     download_name=row["original_name"])




# ----------------------------------------------------------------------
# Access requests: a user asks another user for their private data.
# Access is per user: one approved request covers all of the owner's items.
# ----------------------------------------------------------------------
@app.get("/users")
@login_required
def list_users():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, username FROM users WHERE id <> ? ORDER BY username",
            (session["user_id"],),
        ).fetchall()
    return jsonify(users=[dict(r) for r in rows])


@app.post("/requests")
@login_required
def create_request():
    data = request.get_json(silent=True) or {}
    try:
        owner_id = int(data.get("owner_id"))
    except (TypeError, ValueError):
        return jsonify(error="owner_id wajib diisi"), 400

    if owner_id == session["user_id"]:
        return jsonify(error="Tidak bisa meminta data milik sendiri"), 400

    with get_conn() as conn:
        owner = conn.execute("SELECT id FROM users WHERE id = ?", (owner_id,)).fetchone()
        if not owner:
            return jsonify(error="User tidak ditemukan"), 404
        try:
            cur = conn.execute(
                "INSERT INTO access_requests (requester_id, owner_id) VALUES (?, ?)",
                (session["user_id"], owner_id),
            )
        except sqlite3.IntegrityError:
            return jsonify(error="Permintaan ke user ini sudah pernah dikirim"), 409

    return jsonify(message="Permintaan terkirim", request_id=cur.lastrowid), 201


@app.get("/requests/incoming")
@login_required
def incoming_requests():
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT r.id, u.username AS requester, r.status, r.created_at
               FROM access_requests r JOIN users u ON u.id = r.requester_id
               WHERE r.owner_id = ? ORDER BY r.id DESC""",
            (session["user_id"],),
        ).fetchall()
    return jsonify(requests=[dict(r) for r in rows])


@app.get("/requests/outgoing")
@login_required
def outgoing_requests():
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT r.id, r.owner_id, u.username AS owner, r.status, r.created_at
               FROM access_requests r JOIN users u ON u.id = r.owner_id
               WHERE r.requester_id = ? ORDER BY r.id DESC""",
            (session["user_id"],),
        ).fetchall()
    return jsonify(requests=[dict(r) for r in rows])


def _remove_files(paths):
    for p in paths:
        if os.path.exists(p):
            os.remove(p)


@app.post("/requests/<int:request_id>/approve")
@login_required
def approve_request(request_id):
    """
    The owner approves a request. The server then:
      1. makes a fresh random 256-bit share key (generate_symmetric_key),
      2. decrypts each of the owner's items with the owner's password and
         re-encrypts a copy under the share key (the owner's own copies are
         untouched),
      3. stores the share key sealed under the master key (never in the clear),
      4. returns the share key wrapped with the REQUESTER's RSA public key.
    The owner passes that wrapped key on by email/WhatsApp. Only the
    requester's private key can open it, so the channel can be insecure.
    """
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""

    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    with get_conn() as conn:
        req = conn.execute(
            """SELECT r.id, r.requester_id, r.status, u.public_key
               FROM access_requests r JOIN users u ON u.id = r.requester_id
               WHERE r.id = ? AND r.owner_id = ?""",
            (request_id, session["user_id"]),
        ).fetchone()
    if not req:
        return jsonify(error="Permintaan tidak ditemukan"), 404
    if req["status"] != "pending":
        return jsonify(error="Permintaan sudah diputuskan"), 409
    if not req["public_key"]:
        return jsonify(error="Peminta belum punya public key"), 400

    try:
        master_key = load_master_key()
    except RuntimeError as e:
        return jsonify(error=f"Master key belum dikonfigurasi: {e}"), 500

    with get_conn() as conn:
        items = conn.execute(
            """SELECT i.id, c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.user_id = ? AND c.algorithm = 'AES' ORDER BY i.id""",
            (session["user_id"],),
        ).fetchall()
    if not items:
        return jsonify(error="Kamu belum punya data untuk dibagikan"), 400

    share_key = generate_symmetric_key()
    created = []          # (item_id, path) of the share copies written so far
    try:
        for it in items:
            tmp_path = os.path.join("tmp", uuid.uuid4().hex)
            out_path = os.path.join("storage", f"{uuid.uuid4().hex}.share.enc")
            try:
                decrypt_file(it["enc_path"], tmp_path, password)
                encrypt_file_with_key(tmp_path, out_path, share_key)
            except Exception:
                _remove_files([out_path])
                raise
            finally:
                _remove_files([tmp_path])
            created.append((it["id"], out_path))

        wrapped = wrap_key_material(share_key, req["public_key"].encode())
        sealed = seal_key(share_key, master_key,
                          f"share:{session['user_id']}:{request_id}".encode())
        fingerprint = key_fingerprint(share_key)

        with get_conn() as conn:
            cur = conn.execute(
                "UPDATE access_requests SET status = 'approved' WHERE id = ? AND status = 'pending'",
                (request_id,),
            )
            decided = cur.rowcount == 1
            if decided:
                share_id = conn.execute(
                    """INSERT INTO shares (request_id, owner_id, requester_id, sealed_key, fingerprint)
                       VALUES (?, ?, ?, ?, ?)""",
                    (request_id, session["user_id"], req["requester_id"], sealed, fingerprint),
                ).lastrowid
                conn.executemany(
                    "INSERT INTO share_items (share_id, item_id, enc_path) VALUES (?, ?, ?)",
                    [(share_id, item_id, p) for item_id, p in created],
                )
    except ValueError as e:
        _remove_files([p for _, p in created])
        return jsonify(error=str(e)), 400
    except Exception:
        _remove_files([p for _, p in created])
        raise

    if not decided:       # someone else decided between our check and our update
        _remove_files([p for _, p in created])
        return jsonify(error="Permintaan sudah diputuskan"), 409

    resp = jsonify(message="Permintaan disetujui",
                   share_id=share_id,
                   item_count=len(created),
                   wrapped_key=base64.b64encode(wrapped).decode(),
                   fingerprint=fingerprint)
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.post("/requests/<int:request_id>/reject")
@login_required
def reject_request(request_id):
    with get_conn() as conn:
        cur = conn.execute(
            """UPDATE access_requests SET status = 'rejected'
               WHERE id = ? AND owner_id = ? AND status = 'pending'""",
            (request_id, session["user_id"]),
        )
        if cur.rowcount == 1:
            return jsonify(message="Permintaan ditolak")
        exists = conn.execute(
            "SELECT 1 FROM access_requests WHERE id = ? AND owner_id = ?",
            (request_id, session["user_id"]),
        ).fetchone()
    if not exists:
        return jsonify(error="Permintaan tidak ditemukan"), 404
    return jsonify(error="Permintaan sudah diputuskan"), 409


@app.get("/shared")
@login_required
def list_shared():
    """What others have shared with me: one entry per approved request."""
    with get_conn() as conn:
        shares = conn.execute(
            """SELECT s.id AS share_id, u.username AS owner, s.created_at
               FROM shares s JOIN users u ON u.id = s.owner_id
               WHERE s.requester_id = ? ORDER BY s.id DESC""",
            (session["user_id"],),
        ).fetchall()
        out = []
        for s in shares:
            items = conn.execute(
                """SELECT i.id AS item_id, i.kind, i.original_name
                   FROM share_items si JOIN items i ON i.id = si.item_id
                   WHERE si.share_id = ? ORDER BY i.id""",
                (s["share_id"],),
            ).fetchall()
            out.append({**dict(s), "items": [dict(i) for i in items]})
    return jsonify(shares=out)


@app.post("/shared/<int:share_id>/<int:item_id>")
@login_required
def open_shared_item(share_id, item_id):
    """
    Decrypt one item of a share. The requester sends the wrapped key the owner
    delivered, plus their own RSA private key (used for this request only,
    never stored). The server unwraps the share key and decrypts with it.
    """
    wrapped_b64 = request.form.get("wrapped_key") or ""
    private_key_pem = request.form.get("private_key") or ""
    if not wrapped_b64 or not private_key_pem:
        return jsonify(error="Wrapped key dan private key wajib diisi"), 400

    with get_conn() as conn:
        row = conn.execute(
            """SELECT i.original_name, si.enc_path
               FROM shares s
               JOIN share_items si ON si.share_id = s.id
               JOIN items i ON i.id = si.item_id
               WHERE s.id = ? AND si.item_id = ? AND s.requester_id = ?""",
            (share_id, item_id, session["user_id"]),
        ).fetchone()
    if not row:
        return jsonify(error="Data tidak ditemukan"), 404

    out_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        wrapped = base64.b64decode(wrapped_b64, validate=True)
        share_key = unwrap_key_material(wrapped, private_key_pem.encode())
        decrypt_shared_file(row["enc_path"], out_path, share_key)
        with open(out_path, "rb") as f:
            data = f.read()
    except (ValueError, binascii.Error):
        return jsonify(error="Private key salah atau wrapped key rusak"), 400
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)

    return send_file(BytesIO(data), as_attachment=True,
                     download_name=row["original_name"])


def _key_aad(user_id, item_id, algo):
    # Binds a sealed key to its owner/item/algorithm, so it cannot be moved to another row.
    return f"{user_id}:{item_id}:{algo}".encode()


@app.post("/keys/<int:item_id>/<algo>")
@login_required
def store_key(item_id, algo):
    """
    Store the symmetric key of one of my items securely. The key is sealed
    with AES-256-GCM under the server's master key before it is written, so
    the database never holds it in the clear. The response only returns a
    fingerprint, never the key.
    """
    algo = algo.upper()
    password = request.form.get("password") or ""

    if algo not in {"AES", "DES", "RC4"}:
        return jsonify(error="Algoritma harus AES, DES, atau RC4"), 400
    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    with get_conn() as conn:
        row = conn.execute(
            """SELECT c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.id = ? AND i.user_id = ? AND c.algorithm = ?""",
            (item_id, session["user_id"], algo),
        ).fetchone()
    if not row:
        return jsonify(error="Data tidak ditemukan"), 404

    try:
        master_key = load_master_key()
    except RuntimeError as e:
        return jsonify(error=f"Master key belum dikonfigurasi: {e}"), 500

    key_material = get_key_material(row["enc_path"], password)
    sealed = seal_key(key_material, master_key,
                      _key_aad(session["user_id"], item_id, algo))
    fingerprint = key_fingerprint(key_material)

    with get_conn() as conn:
        conn.execute(
            """INSERT INTO stored_keys (user_id, item_id, algorithm, sealed_key, fingerprint)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (item_id, algorithm)
               DO UPDATE SET sealed_key = excluded.sealed_key,
                             fingerprint = excluded.fingerprint""",
            (session["user_id"], item_id, algo, sealed, fingerprint),
        )

    return jsonify(message="Kunci simetris tersimpan aman",
                   fingerprint=fingerprint), 201


@app.post("/keys/<int:item_id>/<algo>/retrieve")
@login_required
def retrieve_key(item_id, algo):
    """
    Return the stored key of one of my items (base64). Only the owner can
    read it, and only after confirming their password again.
    """
    algo = algo.upper()
    password = request.form.get("password") or ""

    if algo not in {"AES", "DES", "RC4"}:
        return jsonify(error="Algoritma harus AES, DES, atau RC4"), 400
    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    with get_conn() as conn:
        row = conn.execute(
            """SELECT sealed_key FROM stored_keys
               WHERE item_id = ? AND user_id = ? AND algorithm = ?""",
            (item_id, session["user_id"], algo),
        ).fetchone()
    if not row:
        return jsonify(error="Kunci belum tersimpan"), 404

    try:
        master_key = load_master_key()
        key_material = open_key(row["sealed_key"], master_key,
                                _key_aad(session["user_id"], item_id, algo))
    except RuntimeError as e:
        return jsonify(error=f"Master key belum dikonfigurasi: {e}"), 500
    except ValueError as e:
        return jsonify(error=str(e)), 400

    resp = jsonify(key=base64.b64encode(key_material).decode(),
                   fingerprint=key_fingerprint(key_material))
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ----------------------------------------------------------------------
# Assignment 3: digital signatures on PDF documents.
# Each user has a SIGNING key pair that is separate from the key pair used
# to share symmetric keys (a key should do one job). As with the sharing key,
# the private half is handed to the user once and never stored: they send it
# with each signing request, and the server uses it for that request only.
# ----------------------------------------------------------------------
def _lookup_signing_key(fingerprint):
    """The registered signing key for a fingerprint: (username, public_pem) or None."""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT username, sign_public_key FROM users WHERE sign_key_fingerprint = ?",
            (fingerprint,),
        ).fetchone()
    return (row["username"], row["sign_public_key"]) if row else None


def _decrypt_own_document(item_id, password):
    """Decrypt one of my DOCUMENT items. Returns (original_name, bytes) or (None, error_response)."""
    with get_conn() as conn:
        row = conn.execute(
            """SELECT i.original_name, c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.id = ? AND i.user_id = ? AND i.kind = 'DOCUMENT'
                     AND c.algorithm = 'AES'""",
            (item_id, session["user_id"]),
        ).fetchone()
    if not row:
        return None, (jsonify(error="Dokumen tidak ditemukan"), 404)

    out_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        decrypt_file(row["enc_path"], out_path, password)
        with open(out_path, "rb") as f:
            data = f.read()
    except ValueError as e:
        return None, (jsonify(error=str(e)), 400)
    finally:
        _remove_files([out_path])
    return row["original_name"], data


@app.get("/keys/signing")
@login_required
def signing_key_status():
    with get_conn() as conn:
        row = conn.execute(
            "SELECT sign_key_fingerprint FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()
    fp = row["sign_key_fingerprint"] if row else None
    return jsonify(has_key=bool(fp), fingerprint=fp)


@app.post("/keys/signing/generate")
@login_required
def generate_signing_key():
    """
    Make a signing key pair for a user who does not have one yet. The public
    key is stored; the private key is returned ONCE and cannot be recovered.
    An existing key is never replaced, because every earlier signature is
    tied to it.
    """
    data = request.get_json(silent=True) or {}
    if not password_is_valid(session["user_id"], data.get("password") or ""):
        return jsonify(error="Password salah"), 401

    public_pem, private_pem = generate_rsa_keypair()
    fingerprint = public_key_fingerprint(public_pem)

    with get_conn() as conn:
        cur = conn.execute(
            """UPDATE users SET sign_public_key = ?, sign_key_fingerprint = ?
               WHERE id = ? AND sign_public_key IS NULL""",
            (public_pem.decode(), fingerprint, session["user_id"]),
        )
    if cur.rowcount != 1:
        return jsonify(error="Kamu sudah punya signing key"), 409

    resp = jsonify(message="Signing key dibuat. Simpan private key ini, tidak bisa diambil lagi.",
                   private_key=private_pem.decode(), fingerprint=fingerprint)
    resp.headers["Cache-Control"] = "no-store"
    return resp, 201


@app.post("/sign/<int:item_id>")
@login_required
def sign_document(item_id):
    """
    Sign one of my PDF documents with my private signing key. The signed PDF
    is saved as a NEW item, and the original is left untouched.
    """
    password = request.form.get("password") or ""
    private_key_pem = request.form.get("private_key") or ""

    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401
    if not private_key_pem:
        return jsonify(error="Private key wajib diisi"), 400

    with get_conn() as conn:
        me = conn.execute(
            "SELECT sign_public_key, sign_key_fingerprint FROM users WHERE id = ?",
            (session["user_id"],),
        ).fetchone()
    if not me or not me["sign_public_key"]:
        return jsonify(error="Kamu belum punya signing key. Buat dulu di /keys/signing/generate"), 409

    # The key must be MY registered key, otherwise nobody could verify the result.
    try:
        if not keys_match(private_key_pem, me["sign_public_key"]):
            return jsonify(error="Private key tidak cocok dengan signing key terdaftar"), 400
    except PDFSignError as e:
        return jsonify(error=str(e)), 400

    name, data = _decrypt_own_document(item_id, password)
    if name is None:
        return data
    if not data.startswith(b"%PDF-"):
        return jsonify(error="Dokumen ini bukan PDF"), 400

    try:
        signed, info = sign_pdf(data, private_key_pem, session_username())
    except PDFSignError as e:
        return jsonify(error=str(e)), 400

    stem = name[:-4] if name.lower().endswith(".pdf") else name
    tmp_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        with open(tmp_path, "wb") as f:
            f.write(signed)
        new_item = save_encrypted(session["user_id"], "DOCUMENT",
                                  secure_filename(f"{stem}_signed.pdf"), tmp_path, password)
    finally:
        _remove_files([tmp_path])

    with get_conn() as conn:
        conn.execute(
            """INSERT INTO signatures (signer_id, source_item_id, signed_item_id,
                                       key_fingerprint, doc_sha256, signed_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session["user_id"], item_id, new_item, info["fingerprint"],
             info["doc_sha256"], info["signed_at"]),
        )

    return jsonify(message="PDF berhasil ditandatangani", signed_item_id=new_item,
                   fingerprint=info["fingerprint"], doc_sha256=info["doc_sha256"],
                   signed_at=info["signed_at"]), 201


def session_username():
    with get_conn() as conn:
        row = conn.execute("SELECT username FROM users WHERE id = ?",
                           (session["user_id"],)).fetchone()
    return row["username"]


@app.post("/verify")
@login_required
def verify_document():
    """
    Verify the signature(s) inside a PDF: either an uploaded file ("file"),
    or one of my own stored documents ("item_id" + "password"). The result
    comes only from the bytes of the PDF and the signing keys registered in
    this system.
    """
    file = request.files.get("file")
    if file and file.filename:
        data = file.read()
    elif request.form.get("item_id"):
        try:
            item_id = int(request.form["item_id"])
        except ValueError:
            return jsonify(error="item_id tidak valid"), 400
        password = request.form.get("password") or ""
        if not password_is_valid(session["user_id"], password):
            return jsonify(error="Password salah"), 401
        name, data = _decrypt_own_document(item_id, password)
        if name is None:
            return data
    else:
        return jsonify(error="Kirim file PDF, atau item_id dan password"), 400

    if not data.startswith(b"%PDF-"):
        return jsonify(error="File bukan PDF"), 400

    return jsonify(verify_pdf(data, _lookup_signing_key))


PROFILE_FIELDS = ["nama_lengkap", "nrp", "no_hp", "riwayat_medis", "domisili"]


@app.post("/profile")
@login_required
def save_profile():
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""

    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    profile = {k: (data.get(k) or "").strip() for k in PROFILE_FIELDS}
    if not profile["nama_lengkap"] or not profile["nrp"]:
        return jsonify(error="nama_lengkap dan nrp wajib diisi"), 400

    tmp_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(profile, f, ensure_ascii=False)
        item_id = save_encrypted(session["user_id"], "PROFILE",
                                 "profile.json", tmp_path, password)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    return jsonify(message="Data pribadi tersimpan terenkripsi", item_id=item_id), 201




@app.get("/items")
@login_required
def list_items():
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT i.id, i.kind, i.original_name, i.created_at,
                      GROUP_CONCAT(c.algorithm) AS algorithms
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.user_id = ?
               GROUP BY i.id ORDER BY i.id""",
            (session["user_id"],),
        ).fetchall()
    return jsonify(items=[dict(r) for r in rows])


@app.post("/profile/<int:item_id>/<algo>")
@login_required
def read_profile(item_id, algo):
    algo = algo.upper()
    password = request.form.get("password") or ""

    if algo not in {"AES", "DES", "RC4"}:
        return jsonify(error="Algoritma harus AES, DES, atau RC4"), 400
    if not password_is_valid(session["user_id"], password):
        return jsonify(error="Password salah"), 401

    with get_conn() as conn:
        row = conn.execute(
            """SELECT c.enc_path
               FROM items i JOIN item_copies c ON c.item_id = i.id
               WHERE i.id = ? AND i.user_id = ? AND i.kind = 'PROFILE'
                     AND c.algorithm = ?""",
            (item_id, session["user_id"], algo),
        ).fetchone()
    if not row:
        return jsonify(error="Data tidak ditemukan"), 404

    out_path = os.path.join("tmp", uuid.uuid4().hex)
    try:
        decrypt_file(row["enc_path"], out_path, password)
        with open(out_path, "r", encoding="utf-8") as f:
            profile = json.load(f)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    finally:
        if os.path.exists(out_path):
            os.remove(out_path)

    return jsonify(profile=profile)










if __name__ == "__main__":
    app.run(debug=True)
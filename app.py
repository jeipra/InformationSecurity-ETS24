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
)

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



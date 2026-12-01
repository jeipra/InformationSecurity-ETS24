| Name | NRP |
|---|---|
| Fathiya Nayla Husna Wibowo | 5025241204 |
| Mahirah Yasmin Aulia Mawahib | 5025241095 |
| Jeihan Shawmy Prasetya | 5025241132 |
| Alif Muflih Jauhary | 5025241003 |

# OPREC Portal

A small Flask web app we built for the Information Security ETS (midterm) assignment: a committee open-recruitment (OPREC) portal where applicants submit personal data, an ID card photo, supporting documents and an introduction video, each encrypted with AES-256, DES and RC4 before it touches the disk.

## 1. Scenario

Campus organizations run recruitment ("oprec") periods through Google Forms or shared spreadsheets, where applicants hand over full name, student ID, phone number, domicile, and often medical history (allergies, conditions the logistics team needs to know), plus an ID card photo and CV. None of that is normally encrypted, so a leaked link or folder exposes everyone's personal and medical data with nothing in the way.

This project assumes that scenario: an internal portal that still collects the same information, but encrypts every submission on arrival. Even if the server's storage or database is copied, the content stays unreadable without the applicant's password, which is never stored. Accounts and a login exist for the same reason; without them, anyone with a link could read anyone else's submission.

## 2. Analysis performed

Since the assignment asks for a comparison between the three ciphers, the analysis we ran is a throughput benchmark (MB/s) of AES-256-OFB, DES-OFB and RC4, plus an integrity check confirming decryption reproduces the original bytes exactly (`crypto_core.py`, `benchmark()`).

We used throughput rather than a purely theoretical comparison because the app handles very different file sizes in practice, from a few hundred bytes of profile JSON up to a 190 MB video, so speed at realistic sizes is what actually matters for the user experience. The benchmark deliberately uses a low PBKDF2 iteration count, since at the real 600,000 iterations key derivation time would dominate the measurement and hide the cipher speed difference.

Results matched what is generally documented: RC4 fastest (lightweight stream cipher, no block overhead), AES next (hardware-accelerated on most CPUs), DES slowest (small block, older design). This does not change which cipher the app recommends: RC4's keystream biases got it dropped from TLS, and DES's 56-bit key is brute-forceable today, so AES-256 is what the interface suggests, with the other two kept available so the comparison can be reproduced live instead of only from a script.

## 3. Design decisions

**OFB mode for AES and DES.** Both are stream constructions, so no padding is needed and ciphertext length always matches plaintext length, which keeps streaming simple across tiny and very large files alike. OFB was picked over CFB because its keystream depends only on key and IV, not ciphertext, so a corrupted byte in a stored file only corrupts the matching plaintext byte instead of propagating. AES-GCM was skipped since the assignment is scoped around comparing these classical ciphers and modes, not AEAD; integrity is added manually instead (next point).

**Encrypt-then-MAC, self-describing files.** Each `.enc` file stores its own header (algorithm, mode, iteration count, salt, IV) plus an HMAC-SHA256 tag over header and ciphertext. Decryption checks the tag before returning anything, so a wrong password or corrupted file is caught immediately, and `decrypt_file()` writes to a temp path and only renames it once the tag verifies, so a failed decrypt never leaves a broken file behind.

**Key handling.** `derive_keys()` runs PBKDF2-HMAC-SHA256 (random salt, 600,000 iterations) and splits the output into a separate cipher key and HMAC key, since reusing one key for both purposes is a known weakness. This is independent from login: `bcrypt` hashes the account password for authentication, while the file-encryption key is derived fresh from the password typed at encrypt/decrypt time and never stored, so even full server access does not decrypt a file without that password.

**Streaming in 1 MiB chunks.** Needed since uploads go up to 190 MB; reading a whole video into memory per request would not scale if several applicants uploaded around the same time. OFB and RC4 both support incremental processing naturally.

**Three stored copies per submission.** Each item is encrypted and saved once per cipher instead of once overall, which is not how a normal app would be built, but it lets the vault decrypt the same submission with any of the three and get identical content back, so the comparison can be verified against the live app rather than taken on faith. The cost is triple storage, acceptable for a single organization's recruitment period.

**Metadata/ciphertext split.** SQLite holds only metadata (users, items, algorithm/path per copy); the encrypted bytes live under `storage/` under random filenames unrelated to the original name. A database leak alone does not expose file content, and the encrypted files stay portable on their own.

**Plain Flask, vanilla JS.** No frontend framework or ORM, since the point of the project is the cryptography, not the stack.

## Assignment 2: Key Management

Progress so far, for the first requirement: *a user can request to see the private data of other users (including the images and documents)*. Access is granted **per user**: one request covers all of the owner's data.

**Done**

- `access_requests` table (`db.py`): `requester_id`, `owner_id`, `status` (`pending` / `approved` / `rejected`) and `created_at`. `UNIQUE (requester_id, owner_id)` prevents duplicate requests.
- Endpoints (`app.py`), all behind `login_required`:
  - `GET /users`: other users (id and username only).
  - `POST /requests`: send a request to a user. Rejected for yourself (400), an unknown user (404) or a duplicate (409).
  - `GET /requests/incoming` and `GET /requests/outgoing`: requests sent to me and requests I sent, with their status.
  - `POST /requests/<id>/approve` and `/reject`: only the owner can decide, and only while the request is still `pending`.
- UI: a new **Requests** tab (`static/index.html`, `static/js/app.js`) with the user list and a Request access button, incoming requests with Approve / Reject, the status of my own requests, and a **Shared with me** list where an approved requester decrypts the owner's items.

Second requirement: *the requested user generates a symmetric key to share the data to the requesting user*.

**Done**

- Approving a request (`POST /requests/<id>/approve`) now needs the owner's password. The server decrypts each of the owner's items (all kinds, including the profile) and re-encrypts one copy per item under a fresh random 256-bit key (`generate_symmetric_key()`, AES-256-OFB, HMAC tag). The requester never needs the owner's password, and the owner's own password-encrypted copies are left unchanged.
- `crypto_core.py`: `generate_symmetric_key()` (32 random bytes from the OS CSPRNG), `encrypt_file_with_key()` and `decrypt_shared_file()`. The share key is split into a cipher key and a MAC key with HKDF-SHA256, the same two-key split `derive_keys()` makes for passwords.
- `db.py`: `shares` (one per approved request: owner, requester, the sealed share key and its SHA-256 fingerprint) and `share_items` (path of each key-encrypted copy).
- Rejecting still needs no password.

Delivery of the key to the requester (the key itself is exchanged outside the application, so it must be protected on the way):

- The approve response (`Cache-Control: no-store`) returns `wrapped_key`: the share key encrypted with the **requester's RSA public key** (RSA-2048-OAEP-SHA256, the existing `wrap_key_material()`). The UI shows it once in a dialog, and the owner sends it by email or WhatsApp. Anyone who intercepts it cannot use it without the requester's private key, which the requester saved at registration and which the server never stores.
- `GET /shared`: the shares made for me, with the items in each.
- `POST /shared/<share_id>/<item_id>`: the requester sends the wrapped key and their private key (used for this request only, never stored). The server unwraps the share key and decrypts that item. Only the requester of that share can call it; anyone else gets 404.

Third requirement: *the symmetric keys must be stored securely in the system*.

**Done**

- **Approach: envelope encryption.** A symmetric key is never written to the database in the clear. Before it is stored, it is sealed with AES-256-GCM under a **master key** that lives outside the database, in the `OPREC_MASTER_KEY` environment variable (base64 of 32 random bytes). Copying `oprec.db` alone therefore does not reveal any key.
- `crypto_core.py`:
  - `load_master_key()` reads and validates the master key. There is no default value: if the variable is missing or malformed, the call fails instead of falling back to something guessable.
  - `seal_key()` / `open_key()` encrypt and decrypt a key with AES-256-GCM, using a fresh random 12-byte nonce per call. The stored blob is `nonce || tag || ciphertext`. GCM authenticates the blob, so any modification is detected when it is opened.
  - The owner, item and algorithm (`user_id:item_id:algo`) are bound into the GCM tag as associated data, so a sealed key copied to another row cannot be opened.
  - `key_fingerprint()` returns the SHA-256 of a key, which identifies it without revealing it.
- The share key made on approval (second requirement) is stored this way too: sealed with the master key into `shares.sealed_key`, with `share:<owner_id>:<request_id>` as associated data. Only its fingerprint is stored next to it.
- `db.py`: `stored_keys` table with `user_id`, `item_id`, `algorithm`, `sealed_key` (the sealed blob), `fingerprint` and `created_at`. `UNIQUE (item_id, algorithm)` keeps one key per item and algorithm. The raw key is never stored.
- Endpoints (`app.py`), both behind `login_required` and both requiring the owner's password:
  - `POST /keys/<item_id>/<algo>`: seals and stores the key of one of my items. The response contains only the fingerprint.
  - `POST /keys/<item_id>/<algo>/retrieve`: returns the key (base64) to its owner, with `Cache-Control: no-store`.
- If `OPREC_MASTER_KEY` is not set, these two endpoints and `POST /requests/<id>/approve` return a 500 error that says so. Approve checks this before it re-encrypts anything, and the request stays `pending`.

**Setup**

```bash
export OPREC_MASTER_KEY=$(python -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())")
```

Generate it once and keep it outside the repository. If it is lost or changed, the stored keys cannot be opened again; there is no master key rotation yet.

**Limitation.** Anyone who has both the database and the master key can open every stored key, and these keys are enough to decrypt the matching files without the user's password. The master key must be protected like any other server secret.

## 4. Running it locally

```bash
pip install -r requirements.txt
python app.py
```

Before approving a request, set `OPREC_MASTER_KEY` (see Assignment 2, third requirement). Open `http://localhost:5000/`. `oprec.db`, `storage/` and `tmp/` are created automatically and are git-ignored, since they hold real user data once used. Set a real `SECRET_KEY` environment variable before deploying beyond localhost; the fallback in `app.py` is for local development only.

## 5. Project structure

```
app.py            Flask routes: auth, profile, upload, download, access requests
crypto_core.py     AES/DES/RC4 encryption, PBKDF2, HMAC, RSA key wrapping, share keys, master-key sealing, benchmark()
db.py              SQLite schema (users, items, item_copies, access_requests, shares, share_items, stored_keys) and connection helper
static/            Frontend: index.html, app.js, style.css
```

## AI Tools

Originally, we can't decide what database we should use for how much option they are. AI is used to decide that. Here we could see how it gives many recommendation regarding various database we can use. With each of our debugging process happen on our local we almost opting for `mongoDb` database. The idea is, it's more flexible to use online based database. However in the end we decide to use `sqlite` because of the familiarity of it's query and also already has it's own library on python. 

[Conversation History](https://chatgpt.com/s/t_6ae0ba76ce2081918926f4119c38379a)

<img width="712" height="724" alt="image" src="https://github.com/user-attachments/assets/6e2d1e48-a1bb-47af-af73-4437901f7ea3" />

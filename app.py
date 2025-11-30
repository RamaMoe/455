from flask import Flask, render_template, request, redirect, session, url_for, send_file, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from aes.aes_core import encrypt_block
from aes.decrypt_core import decrypt_block
from aes.state import format_state_for_display
import os, json, io, datetime, re

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET", "change_this_secret_for_prod")

# -------------------------
# Database setup
# -------------------------
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///aes_app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

class UserKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    key = db.Column(db.String(64), nullable=False)

# -------------------------
# Helpers: bytes/hex/pad
# -------------------------
def bytes_to_hex(b: bytes) -> str:
    return b.hex()

def hex_to_bytes(h: str) -> bytes:
    return bytes.fromhex(h)

def pkcs7_pad(block_bytes: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(block_bytes) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return block_bytes + bytes([pad_len]) * pad_len

def pkcs7_unpad(padded: bytes) -> bytes:
    if len(padded) == 0 or len(padded) % 16 != 0:
        raise ValueError("Invalid padded length")
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid padding length")
    if padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding bytes")
    return padded[:-pad_len]

def chunk_bytes(b: bytes, size: int = 16):
    for i in range(0, len(b), size):
        yield b[i:i+size]

# -------------------------
# AES Multi-block wrappers
# -------------------------
def encrypt_any_text_debug(plain_text: str, key_hex: str):
    plain_bytes = plain_text.encode('utf-8')
    padded = pkcs7_pad(plain_bytes, 16)

    ciphertext_hex_blocks = []
    blocks_debug = []

    for idx, blk in enumerate(chunk_bytes(padded, 16)):
        blk_hex = bytes_to_hex(blk).upper()
        ct_hex, round_states, round_keys = encrypt_block(blk_hex, key_hex)
        ciphertext_hex_blocks.append(ct_hex)

        rounds = []
        for r in range(len(round_states)):
            rounds.append({
                "round_num": r,
                "state": format_state_for_display(round_states[r]),
                "key": format_state_for_display(round_keys[r])
            })

        blocks_debug.append({
            "index": idx,
            "input_block": blk_hex,
            "output_block": ct_hex,
            "rounds": rounds
        })

    full_cipher_hex = ''.join(ciphertext_hex_blocks).upper()
    return full_cipher_hex, blocks_debug


def decrypt_any_hex_debug(cipher_hex_full: str, key_hex: str):
    h = cipher_hex_full.replace(' ', '').strip().upper()
    if len(h) == 0 or len(h) % 32 != 0:
        raise ValueError("Ciphertext hex must be non-empty & multiple of 32 hex chars.")

    plaintext_bytes_blocks = []
    blocks_debug = []

    for idx in range(0, len(h), 32):
        blk_hex = h[idx:idx+32]
        pt_hex, round_states, round_keys = decrypt_block(blk_hex, key_hex)
        plaintext_bytes_blocks.append(bytes.fromhex(pt_hex))

        rounds = []
        for r in range(len(round_states)):
            rounds.append({
                "round_num": r,
                "state": format_state_for_display(round_states[r]),
                "key": format_state_for_display(round_keys[r])
            })

        blocks_debug.append({
            "index": idx // 32,
            "input_block": blk_hex,
            "output_block": pt_hex,
            "rounds": rounds
        })

    combined = b''.join(plaintext_bytes_blocks)
    unpadded = pkcs7_unpad(combined)

    try:
        decoded = unpadded.decode('utf-8')
    except UnicodeDecodeError:
        decoded = unpadded.decode('utf-8', errors='replace')

    return decoded, blocks_debug

# -------------------------
# User Storage Helpers (for login/signup)
# -------------------------
USERS_FILE = "users.json"

def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_users(users):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)

# -------------------------
# Password Validation
# -------------------------
PASSWORD_REGEX = {
    "length": (lambda s: len(s) >= 8, "At least 8 characters"),
    "upper": (lambda s: re.search(r'[A-Z]', s), "At least one uppercase letter"),
    "lower": (lambda s: re.search(r'[a-z]', s), "At least one lowercase letter"),
    "digit": (lambda s: re.search(r'\d', s), "At least one digit"),
    "special": (lambda s: re.search(r'[!@#$%^&*()_+\-=\[\]{};:\\|,.<>\/?]', s), "At least one special character"),
}

def validate_password_strength(pw: str):
    errors = []
    for key, (fn, msg) in PASSWORD_REGEX.items():
        if not fn(pw):
            errors.append(msg)
    return errors

# -------------------------
# Authentication Middleware
# -------------------------
def login_required(func):
    from functools import wraps
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper

# -------------------------
# Signup / Login / Logout
# -------------------------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not username:
            return render_template("signup.html", error="Username required")

        if password != confirm:
            return render_template("signup.html", error="Passwords do not match")

        errors = validate_password_strength(password)
        if errors:
            return render_template("signup.html", error="; ".join(errors))

        users = load_users()
        if username in users:
            return render_template("signup.html", error="Username already exists")

        users[username] = {
            "pw_hash": generate_password_hash(password),
            "created": datetime.datetime.utcnow().isoformat()
        }
        save_users(users)
        return redirect(url_for("login"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        users = load_users()
        user = users.get(username)

        if not user or not check_password_hash(user["pw_hash"], password):
            return render_template("login.html", error="Invalid username or password")

        session["username"] = username
        return redirect(url_for("aes_view"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# -------------------------
# AES Page
# -------------------------
@app.route("/aes", methods=["GET", "POST"])
@login_required
def aes_view():
    result = None
    error = None
    input_text = ''
    input_key = ''
    mode = 'encrypt'
    username = session["username"]

    # Load the user's last saved key from DB
    user_key_entry = UserKey.query.filter_by(username=username).first()
    if user_key_entry:
        input_key = user_key_entry.key

    if request.method == 'POST':
        mode = request.form.get("mode", "encrypt")
        input_text = request.form.get("plaintext", "")
        key_hex = request.form.get("key", "").strip().upper()
        input_key = key_hex

        # Validate key
        try:
            int(key_hex, 16)
        except:
            return render_template("index.html", error="Key must be hex", input_plaintext=input_text,
                                   input_key=input_key, mode=mode)

        if len(key_hex) != 32:
            return render_template("index.html", error="Key must be 32 hex characters",
                                   input_plaintext=input_text, input_key=input_key, mode=mode)

        # Save/update key in DB
        if user_key_entry:
            user_key_entry.key = key_hex
        else:
            new_key_entry = UserKey(username=username, key=key_hex)
            db.session.add(new_key_entry)
        db.session.commit()

        try:
            if mode == "encrypt":
                ciphertext_hex, blocks_debug = encrypt_any_text_debug(input_text, key_hex)
                result = {"label": "Ciphertext (hex)", "output": ciphertext_hex, "blocks": blocks_debug}

            else:
                cipher_hex_clean = input_text.replace(' ', '').strip()
                int(cipher_hex_clean, 16)
                decoded_text, blocks_debug = decrypt_any_hex_debug(cipher_hex_clean, key_hex)
                result = {"label": "Recovered Plaintext", "output": decoded_text, "blocks": blocks_debug}

        except Exception as e:
            error = str(e)

    return render_template("index.html",
                           result=result,
                           error=error,
                           input_plaintext=input_text,
                           input_key=input_key,
                           mode=mode,
                           username=username
                           )

# -------------------------
# JSON download
# -------------------------
@app.route("/download_json", methods=["POST"])
@login_required
def download_json():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No JSON provided"}), 400

    fname = f"aes_debug_{session['username']}_{datetime.datetime.utcnow().strftime('%Y%m%dT%H%M%S')}.json"
    buf = io.BytesIO()
    buf.write(json.dumps(data, indent=2).encode())
    buf.seek(0)

    return send_file(buf, download_name=fname, as_attachment=True, mimetype="application/json")

# -------------------------
# Root redirects to AES
# -------------------------
@app.route("/")
def root():
    if "username" not in session:
        return redirect(url_for("login"))
    return redirect(url_for("aes_view"))

# -------------------------
# Run App
# -------------------------
if __name__ == "__main__":
    # Make sure DB tables exist
    with app.app_context():
        db.create_all()
    app.run(debug=True)

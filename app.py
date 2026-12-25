from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, flash, abort, g, Response
)
import csv
import io
from PIL import Image, ImageOps, UnidentifiedImageError

Image.MAX_IMAGE_PIXELS = 25_000_000  # Guard against decompression bombs
from markupsafe import escape as html_escape
from functools import wraps
import sqlite3
from urllib.parse import quote, urlparse
import time
from collections import defaultdict
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from database import get_db, init_db, seed_demo_data
from datetime import datetime, timedelta
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os
import re
import hmac
import hashlib
import secrets
import difflib


def load_env_file(env_path):
    """Load simple KEY=VALUE pairs from a local .env file if it exists."""
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, 'r', encoding='utf-8') as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


def calculate_similarity(s1, s2):
    if s1 is None or s2 is None:
        return 0
    return difflib.SequenceMatcher(None, s1.lower(), s2.lower()).ratio()


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_env_file(os.path.join(BASE_DIR, '.env'))


def get_or_create_secret_key():
    """Read FLASK_SECRET_KEY from env or persist a strong generated key locally."""
    env_key = os.environ.get('FLASK_SECRET_KEY', '').strip()
    if env_key:
        return env_key
    key_file = os.path.join(BASE_DIR, '.secret_key')
    try:
        if os.path.exists(key_file):
            with open(key_file, 'r', encoding='utf-8') as f:
                saved = f.read().strip()
                if len(saved) >= 32:
                    return saved
        new_key = secrets.token_hex(32)
        with open(key_file, 'w', encoding='utf-8') as f:
            f.write(new_key)
        return new_key
    except OSError:
        return secrets.token_hex(32)


app = Flask(__name__)
app.secret_key = get_or_create_secret_key()

# Security & upload limits
PROFILE_PIC_MAX_BYTES = 2 * 1024 * 1024   # 2 MB max per profile picture
ITEM_PHOTO_MAX_BYTES = 5 * 1024 * 1024    # 5 MB max per item/location photo
app.config['MAX_CONTENT_LENGTH'] = 11 * 1024 * 1024  # Allows two 5 MB photos + form fields in one request
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get('FLASK_COOKIE_SECURE', 'false').strip().lower() in ('1', 'true', 'yes')
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

app.config['UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'static', 'uploads', 'profile_pics')
app.config['ITEM_UPLOAD_FOLDER'] = os.path.join(BASE_DIR, 'static', 'uploads', 'items')
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['ITEM_UPLOAD_FOLDER'], exist_ok=True)

# Simple in-memory rate limiter for auth endpoints
_RATE_LIMIT_BUCKETS = defaultdict(list)


def is_rate_limited(bucket_key, max_attempts, window_seconds):
    now = time.time()
    cutoff = now - window_seconds
    # Periodically prune stale buckets so memory stays bounded
    if len(_RATE_LIMIT_BUCKETS) > 1000:
        stale_keys = [k for k, vals in _RATE_LIMIT_BUCKETS.items() if not vals or vals[-1] <= cutoff]
        for k in stale_keys:
            _RATE_LIMIT_BUCKETS.pop(k, None)
    attempts = [t for t in _RATE_LIMIT_BUCKETS[bucket_key] if t > cutoff]
    _RATE_LIMIT_BUCKETS[bucket_key] = attempts
    return len(attempts) >= max_attempts


def clean_text(value, max_len=255):
    """Strip control characters and enforce a safe max length."""
    if value is None:
        return ''
    text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', str(value)).strip()
    return text[:max_len]


def save_jpeg_upload(file_storage, folder, prefix, max_bytes=ITEM_PHOTO_MAX_BYTES, max_dim=1200):
    """
    Validate genuine JPEG bytes, enforce per-file size cap, auto-orient & resize with Pillow,
    strip EXIF/GPS metadata for privacy, and store under a random safe filename.
    """
    if not file_storage or not file_storage.filename:
        return None
    if not is_allowed_jpeg(file_storage):
        return 'invalid_type'

    stream = file_storage.stream
    pos = stream.tell()
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(pos)
    if size <= 0 or size > max_bytes:
        return 'too_large'

    try:
        img = Image.open(stream)
        img = ImageOps.exif_transpose(img)
        if img.mode != 'RGB':
            img = img.convert('RGB')
        # Resize proportionally only if larger than max_dim
        if max(img.width, img.height) > max_dim:
            img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
        # Re-encode to fresh JPEG buffer (drops all EXIF/GPS/camera metadata)
        out = io.BytesIO()
        quality = 85 if max_dim <= 600 else 82
        img.save(out, format='JPEG', quality=quality, optimize=True)
        encoded = out.getvalue()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, ValueError):
        return 'invalid_type'

    safe_prefix = re.sub(r'[^A-Za-z0-9_-]', '', prefix)[:32] or 'upload'
    filename = f"{safe_prefix}_{secrets.token_hex(8)}.jpg"
    folder_abs = os.path.abspath(folder)
    dest_path = os.path.abspath(os.path.join(folder_abs, filename))
    if os.path.commonpath([folder_abs, dest_path]) != folder_abs:
        return 'invalid_type'
    with open(dest_path, 'wb') as f:
        f.write(encoded)
    return filename


def safe_delete_upload(filename, folder):
    """Safely remove an uploaded file if it resides strictly within folder."""
    if not filename:
        return
    folder_abs = os.path.abspath(folder)
    target = os.path.abspath(os.path.join(folder_abs, os.path.basename(filename)))
    if os.path.commonpath([folder_abs, target]) == folder_abs and os.path.isfile(target):
        try:
            os.remove(target)
        except OSError:
            pass


def csv_safe(val):
    """Neutralize spreadsheet formula injection (CWE-1236) in exported CSV cells."""
    text = '' if val is None else str(val)
    if text and text[0] in ('=', '+', '-', '@', '\t', '\r'):
        return "'" + text
    return text


def user_initials(name, fallback=''):
    """Return 1-2 uppercase initials from a user's full name (e.g. 'Viraj Adani' -> 'VA', 'Bhavna Shah' -> 'BS')."""
    parts = [p for p in re.split(r'\s+', (name or '').strip()) if p]
    if not parts:
        fb = (fallback or '').strip()
        return fb[:2].upper() if fb else 'U'
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def has_profile_pic(filename):
    """Return True only if filename is non-empty and exists inside UPLOAD_FOLDER."""
    if not filename:
        return False
    folder_abs = os.path.abspath(app.config['UPLOAD_FOLDER'])
    target = os.path.abspath(os.path.join(folder_abs, os.path.basename(filename)))
    return os.path.commonpath([folder_abs, target]) == folder_abs and os.path.isfile(target)


_AVATAR_GRADIENTS = [
    'linear-gradient(135deg, #2563eb 0%, #1e3a8a 100%)',
    'linear-gradient(135deg, #0284c7 0%, #0f4c81 100%)',
    'linear-gradient(135deg, #4f46e5 0%, #312e81 100%)',
    'linear-gradient(135deg, #0d9488 0%, #115e59 100%)',
    'linear-gradient(135deg, #7c3aed 0%, #4c1d95 100%)',
    'linear-gradient(135deg, #1d4ed8 0%, #0e7490 100%)',
]


def avatar_gradient(seed):
    """Pick a deterministic pleasing gradient for a user's initials avatar."""
    text = (seed or 'U').strip().lower()
    idx = sum(ord(ch) for ch in text) % len(_AVATAR_GRADIENTS)
    return _AVATAR_GRADIENTS[idx]


app.jinja_env.globals['user_initials'] = user_initials
app.jinja_env.globals['has_profile_pic'] = has_profile_pic
app.jinja_env.globals['avatar_gradient'] = avatar_gradient


def verify_same_origin():
    """Block cross-origin browser requests to cookie-authenticated API endpoints."""
    origin = request.headers.get('Origin')
    if origin:
        parsed_origin = urlparse(origin)
        expected_host = request.host
        if parsed_origin.netloc and parsed_origin.netloc != expected_host:
            return False
    return True


def record_attempt(bucket_key):
    _RATE_LIMIT_BUCKETS[bucket_key].append(time.time())


def clear_attempts(bucket_key):
    _RATE_LIMIT_BUCKETS.pop(bucket_key, None)


def is_safe_redirect_url(url):
    """Allow only relative single-slash URLs to prevent open redirects."""
    if not url or not isinstance(url, str):
        return False
    url = url.strip()
    if not url.startswith('/') or url.startswith('//') or '\\' in url:
        return False
    parsed = urlparse(url)
    return parsed.scheme == '' and parsed.netloc == ''


def validate_item_type(item_type):
    return item_type in ('lost', 'found')


def get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


@app.before_request
def enforce_csrf():
    if app.config.get('WTF_CSRF_ENABLED') is False:
        return
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        # JSON API endpoints check origin/header or session auth separately
        if request.path.startswith('/api/'):
            return
        sent_token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token', '')
        expected = session.get('csrf_token', '')
        if not expected or not sent_token or not hmac.compare_digest(expected, sent_token):
            flash('Your session expired or the request could not be verified. Please try again.', 'error')
            ref = request.referrer
            if ref:
                parsed = urlparse(ref)
                rel = parsed.path + (f'?{parsed.query}' if parsed.query else '')
                if is_safe_redirect_url(rel):
                    return redirect(rel)
            return redirect(url_for('login'))


@app.after_request
def add_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=()')
    response.headers.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
    response.headers.setdefault('Cross-Origin-Resource-Policy', 'same-origin')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "object-src 'none'"
    )
    if app.config.get('SESSION_COOKIE_SECURE'):
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if 'user_id' in session and (response.mimetype in ('text/html', 'application/json')):
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
        response.headers['Pragma'] = 'no-cache'
    return response


@app.errorhandler(400)
def bad_request(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Bad request'}), 400
    flash('Invalid request. Please check your input and try again.', 'error')
    return redirect(url_for('dashboard' if 'user_id' in session else 'login'))


@app.errorhandler(403)
def forbidden(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Forbidden'}), 403
    flash('You do not have permission to access that page.', 'error')
    return redirect(url_for('dashboard' if 'user_id' in session else 'login'))


@app.errorhandler(404)
def not_found(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Not found'}), 404
    return '<h1>404 – Page Not Found</h1><p><a href="/">Return Home</a></p>', 404


@app.errorhandler(429)
def too_many_requests(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Too many requests. Please slow down.'}), 429
    flash('Too many requests. Please wait a moment and try again.', 'error')
    return redirect(url_for('dashboard' if 'user_id' in session else 'login'))


@app.errorhandler(500)
def server_error(e):
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Internal server error'}), 500
    return '<h1>500 – Something went wrong</h1><p>Please try again later. <a href="/">Return Home</a></p>', 500


@app.errorhandler(413)
def file_too_large(e):
    flash('Uploaded files are too large. Max 2 MB for profile photo and 5 MB per item/location photo.', 'error')
    return redirect(url_for('dashboard' if 'user_id' in session else 'login'))

# Ensure tables and migrated columns exist even when launched via `flask run`
init_db()
seed_demo_data()


# ──────────────────────────────────────────────────────────────────────────────
# Security, Email & AI Detection Helpers
# ──────────────────────────────────────────────────────────────────────────────
def is_password_hashed(stored_password):
    if not stored_password:
        return False
    return stored_password.startswith(('pbkdf2:', 'scrypt:', 'argon2:'))


def verify_password(stored_password, provided_password):
    if not stored_password or provided_password is None:
        return False
    if is_password_hashed(stored_password):
        return check_password_hash(stored_password, provided_password)
    return hmac.compare_digest(stored_password, provided_password)


def hash_password(plain_password):
    return generate_password_hash(plain_password)


def is_allowed_jpeg(file_storage):
    """Allow only genuine JPG/JPEG uploads (extension + JPEG magic bytes)."""
    if not file_storage or not file_storage.filename:
        return False
    ext = os.path.splitext(file_storage.filename)[1].lower().lstrip('.')
    if ext not in ('jpg', 'jpeg'):
        return False
    pos = file_storage.stream.tell()
    header = file_storage.stream.read(3)
    file_storage.stream.seek(pos)
    return header == b'\xff\xd8\xff'


def parse_contact(contact):
    """Extract email and/or phone number from a contact string for mailto:/tel: links."""
    text = (contact or '').strip()
    email_match = re.search(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}', text)
    email = email_match.group(0) if email_match else None

    # Strip matched email before searching for phone digits so numbers in roll/email aren't picked up
    without_email = text.replace(email, ' ') if email else text
    phone_href = None
    phone_display = None
    for m in re.finditer(r'\+?\d[\d\s\-().]{6,}\d', without_email):
        raw = m.group(0).strip()
        cleaned = re.sub(r'[^\d+]', '', raw)
        digit_count = len(re.sub(r'\D', '', cleaned))
        if 7 <= digit_count <= 15:
            phone_href = cleaned
            phone_display = raw
            break

    return {
        'email': email,
        'phone_href': phone_href,
        'phone_display': phone_display,
    }


app.jinja_env.globals['parse_contact'] = parse_contact


def broadcast_new_report_alert(conn, item_type, title, category, location,
                               reporter_id, reporter_name, reporter_roll,
                               exclude_admins=False):
    """Send an in-portal alert notification to all users when a lost/found item is reported."""
    if exclude_admins:
        recipients = conn.execute(
            "SELECT id FROM users WHERE id != ? AND (role IS NULL OR role != 'admin')",
            (reporter_id,)
        ).fetchall()
    else:
        recipients = conn.execute(
            "SELECT id FROM users WHERE id != ?",
            (reporter_id,)
        ).fetchall()

    if item_type == 'lost':
        ntype = 'lost_alert'
        msg = f"New Lost Item Reported: '{title}' ({category}) at {location} by {reporter_name} ({reporter_roll})."
    else:
        ntype = 'found_alert'
        msg = f"New Found Item Reported: '{title}' ({category}) at {location} by {reporter_name} ({reporter_roll})."

    target = f"/search?q={quote(title)}&type={item_type}"
    for r in recipients:
        send_notification(r['id'], msg, ntype, conn=conn, target_url=target)


def hash_reset_token(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def send_email(to_email, subject, html_body, text_body=None):
    """Send email via SMTP when configured; otherwise print a preview to server logs."""
    smtp_host = os.environ.get('SMTP_HOST', 'smtp.gmail.com').strip()
    smtp_port = int(os.environ.get('SMTP_PORT', '587').strip() or 587)
    smtp_user = os.environ.get('SMTP_USER', '').strip()
    smtp_pass = os.environ.get('SMTP_PASSWORD', '').strip()
    smtp_from = os.environ.get('SMTP_FROM', smtp_user).strip()
    use_tls = os.environ.get('SMTP_USE_TLS', 'true').strip().lower() not in ('0', 'false', 'no')

    if not text_body:
        text_body = re.sub(r'<[^>]+>', '', html_body)

    if not smtp_user or not smtp_pass:
        print("=" * 72)
        print("[EMAIL NOT SENT - SMTP NOT CONFIGURED]")
        print(f"To      : {to_email}")
        print(f"Subject : {subject}")
        print("-" * 72)
        print(text_body)
        print("-" * 72)
        print("Tip: Copy .env.example to .env and set SMTP_USER / SMTP_PASSWORD.")
        print("=" * 72)
        return False

    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = smtp_from
    msg['To'] = to_email
    msg.attach(MIMEText(text_body, 'plain', 'utf-8'))
    msg.attach(MIMEText(html_body, 'html', 'utf-8'))

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            if use_tls:
                server.starttls()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_from, [to_email], msg.as_string())
        return True
    except Exception as exc:
        print(f"[EMAIL ERROR] Failed sending email to {to_email}: {exc}")
        return False


# Weighted keyword/phrase dictionary for offline AI sensitivity detection
SENSITIVITY_RULES = {
    'Confidential / Official Document': (0.55, [
        'passport', 'visa', 'aadhaar', 'aadhar', 'pan card', 'voter id',
        'driving license', 'driving licence', 'driver license', 'ssn',
        'national id', 'birth certificate', 'marksheet', 'mark sheet',
        'degree certificate', 'transcript', 'admit card', 'hall ticket',
        'exam paper', 'question paper', 'answer sheet', 'confidential',
        'sealed envelope', 'legal document', 'property paper', 'cheque',
        'checkbook', 'passbook', 'bank statement', 'medical report',
        'prescription', 'contract', 'agreement', 'id card', 'student id',
        'college id', 'staff id', 'faculty id', 'smart card', 'access card',
        'keycard', 'rfid card', 'badge', 'rc book', 'registration certificate',
        'insurance paper', 'classified', 'restricted', 'original document',
        'certificate',
    ]),
    'Financial / Cash / Jewelry': (0.52, [
        'wallet', 'purse', 'credit card', 'debit card', 'atm card',
        'bank card', 'visa card', 'mastercard', 'rupay', 'cash', 'money',
        'currency', 'rupees', 'inr', 'dollars', 'usd', 'fees', 'salary',
        'gold', 'gold chain', 'gold ring', 'silver ring', 'silver chain',
        'silver bracelet', 'silver necklace', 'silver coin', 'silver jewelry',
        'silver jewellery', 'diamond', 'platinum', 'jewelry', 'jewellery',
        'ring', 'necklace', 'chain', 'bracelet', 'bangle', 'earring',
        'pendant', 'mangalsutra', 'watch', 'rolex', 'tissot', 'fossil',
        'omega', 'smartwatch', 'apple watch',
    ]),
    'High-Value Electronics': (0.48, [
        'laptop', 'macbook', 'ultrabook', 'thinkpad', 'chromebook', 'ipad',
        'tablet', 'iphone', 'smartphone', 'oneplus', 'samsung', 'pixel',
        'mobile', 'phone', 'camera', 'dslr', 'canon', 'nikon', 'sony',
        'gopro', 'airpods', 'earbuds', 'headphones', 'headset', 'hard disk',
        'hard drive', 'external drive', 'ssd', 'graphics card', 'gpu',
        'kindle', 'playstation', 'xbox', 'nintendo', 'switch', 'drone',
        'projector', 'microphone',
    ]),
    'Digital Data / Credentials': (0.50, [
        'pen drive', 'pendrive', 'usb', 'flash drive', 'sd card',
        'memory card', 'microsd', 'sim card', 'otp', 'password',
        'credentials', 'secret', 'private key', 'research data',
        'thesis', 'source code', 'backup drive', 'security token', 'dongle',
    ]),
    'Sensitive Keys / Access': (0.45, [
        'car key', 'bike key', 'scooter key', 'activa key', 'house key',
        'room key', 'lab key', 'master key', 'locker key', 'safe key',
        'office key', 'key fob', 'vehicle key', 'hostel key', 'keychain',
        'keys',
    ]),
    'Urgency / High-Value Indicator': (0.28, [
        'expensive', 'valuable', 'costly', 'precious', 'urgent', 'emergency',
        'irreplaceable', 'heirloom', 'important', 'sensitive', 'private',
        'original', 'signed', 'premium', 'brand new', 'high value',
    ]),
}

CATEGORY_BASE_WEIGHTS = {
    'ID/Cards': 0.50,
    'Wallet/Purse': 0.50,
    'Electronics': 0.25,
    'Keys': 0.30,
    'Bags': 0.08,
}


def analyze_item_sensitivity(title, description, category='', location=''):
    """
    Analyze a lost/found report for valuable or confidential items.
    Returns dict with is_flagged, score (0-1), level, reason, matched_terms.
    """
    combined = f"{title or ''} {description or ''} {location or ''}".lower()
    combined_clean = re.sub(r'[^a-z0-9₹$.,\s/-]', ' ', combined)
    tokens = set(re.findall(r'[a-z0-9]+', combined_clean))

    total_score = 0.0
    matched_categories = []
    matched_terms = []

    # 1) Category prior
    cat_weight = CATEGORY_BASE_WEIGHTS.get((category or '').strip(), 0.0)
    if cat_weight > 0:
        total_score += cat_weight
        if cat_weight >= 0.45:
            matched_categories.append(f"Category '{category}'")

    # 2) Exact phrase / word-boundary matching + fuzzy typo check for key single words
    for group_name, (weight, terms) in SENSITIVITY_RULES.items():
        group_hits = []
        for term in terms:
            pattern = r'\b' + re.escape(term) + r's?\b'
            if re.search(pattern, combined_clean):
                group_hits.append(term)
            elif ' ' not in term and len(term) >= 6:
                for tok in tokens:
                    if (
                        len(tok) >= 6
                        and abs(len(term) - len(tok)) <= 1
                        and not term.startswith(tok)
                        and not tok.startswith(term)
                        and difflib.SequenceMatcher(None, term, tok).ratio() >= 0.85
                    ):
                        group_hits.append(f"{tok}~{term}")
                        break
        if group_hits:
            # First hit contributes full weight; extra hits add small reinforcement
            total_score += weight + min(0.15, (len(group_hits) - 1) * 0.05)
            matched_categories.append(group_name)
            matched_terms.extend(group_hits[:3])

    # 3) Currency / monetary value detection (e.g., ₹5000, Rs. 10,000, $200, worth 15000)
    money_patterns = [
        r'(?:₹|rs\.?|inr)\s*([\d,]+)',
        r'\$\s*([\d,]+)',
        r'(?:worth|value|price|cost|paid|amount)\s*(?:of|is|:)?\s*(?:₹|rs\.?|inr|\$)?\s*([\d,]+)',
    ]
    for pat in money_patterns:
        for m in re.finditer(pat, combined_clean):
            raw_num = m.group(1).replace(',', '')
            if raw_num.isdigit():
                val = int(raw_num)
                is_usd = '$' in m.group(0)
                if (is_usd and val >= 20) or (not is_usd and val >= 1000):
                    total_score += 0.50
                    matched_categories.append('High Monetary Value')
                    matched_terms.append(m.group(0).strip())
                    break

    # Deduplicate while preserving order
    matched_categories = list(dict.fromkeys(matched_categories))
    matched_terms = list(dict.fromkeys(matched_terms))[:6]

    score = min(1.0, round(total_score, 2))
    is_flagged = score >= 0.45

    if score >= 0.75:
        level = 'high'
    elif score >= 0.45:
        level = 'medium'
    else:
        level = 'low'

    if is_flagged:
        reason_parts = []
        if matched_categories:
            reason_parts.append(', '.join(matched_categories[:3]))
        if matched_terms:
            reason_parts.append(f"keywords: {', '.join(matched_terms)}")
        reason = "AI detected " + " — ".join(reason_parts) if reason_parts else "AI flagged as potentially valuable or confidential"
    else:
        reason = ""

    return {
        'is_flagged': is_flagged,
        'score': score,
        'level': level,
        'reason': reason,
        'matched_terms': matched_terms,
    }


def notify_admins_valuable_item(conn, item_type, item_id, title, category, location,
                                reporter_id, reporter_name, reporter_roll, source, ai_reason=''):
    """Alert all admins via in-app notification, direct message, and optional email."""
    admins = conn.execute("SELECT id, name, email FROM users WHERE role='admin'").fetchall()
    if not admins:
        return 0

    label = "USER REPORT TO ADMIN" if source == 'user' else "AI AUTO-ALERT"
    reason_line = f" Reason: {ai_reason}." if ai_reason else ""

    notif_msg = (
        f"[{label}] {item_type.upper()} valuable/confidential item: '{title}' "
        f"({category}) at {location}, reported by {reporter_name} ({reporter_roll}).{reason_line}"
    )
    chat_msg = (
        f"[{label} - Valuable/Confidential {item_type.title()} Item]\n"
        f"Item: {title}\n"
        f"Category: {category}\n"
        f"Location: {location}\n"
        f"Reported by: {reporter_name} ({reporter_roll})"
        + (f"\nDetection: {ai_reason}" if ai_reason else "\nReporter manually flagged this item for Administration attention.")
    )

    email_subject = f"[{label}] {item_type.title()} Item: {title} ({category})"
    email_text = chat_msg + "\n\nPlease review this alert in the Admin Control Panel."
    safe_title = html_escape(title)
    safe_category = html_escape(category)
    safe_location = html_escape(location)
    safe_reporter = html_escape(reporter_name)
    safe_roll = html_escape(reporter_roll)
    safe_reason = html_escape(ai_reason) if ai_reason else ''
    safe_type = html_escape(item_type.title())
    email_html = f"""
    <div style="font-family:Roboto,Arial,sans-serif;max-width:560px;margin:0 auto;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
      <div style="background:{'#c0392b' if source == 'user' else '#d97706'};color:#fff;padding:16px 20px;">
        <h2 style="margin:0;font-size:18px;">{html_escape(label)}</h2>
        <p style="margin:4px 0 0;font-size:13px;opacity:0.9;">VVP Campus Lost &amp; Found Portal</p>
      </div>
      <div style="padding:20px;color:#1e293b;font-size:14px;line-height:1.6;">
        <p><strong>Item Type:</strong> {safe_type}</p>
        <p><strong>Title:</strong> {safe_title}</p>
        <p><strong>Category:</strong> {safe_category}</p>
        <p><strong>Location:</strong> {safe_location}</p>
        <p><strong>Reported By:</strong> {safe_reporter} ({safe_roll})</p>
        {f'<p><strong>Details:</strong> {safe_reason}</p>' if safe_reason else '<p>The reporter manually checked <em>Report to Admin / Administration</em>.</p>'}
        <p style="margin-top:16px;color:#64748b;font-size:12px;">Please sign in to the Admin Panel to review and follow up.</p>
      </div>
    </div>
    """

    for admin in admins:
        target = f"/chat/{item_type}/{item_id}/{reporter_id}" if admin['id'] != reporter_id else "/admin_dashboard"
        send_notification(admin['id'], notif_msg, 'admin_alert', conn=conn, target_url=target)
        if admin['id'] != reporter_id:
            conn.execute(
                "INSERT INTO messages (sender_id, receiver_id, item_type, item_id, content) VALUES (?,?,?,?,?)",
                (reporter_id, admin['id'], item_type, item_id, chat_msg)
            )
        if admin['email']:
            send_email(admin['email'], email_subject, email_html, email_text)

    return len(admins)


SAFE_USER_COLS = (
    "id, roll_number, name, first_name, last_name, email, department, year, "
    "current_sem, gender, dob, mobile_no, enrollment_no, role, address, phone_no, "
    "category, profile_pic, course_type, academic_year_start, academic_year_end, "
    "admission_date, admission_year, created_at"
)


def fetch_current_user():
    """Fetch the logged-in user from DB once per request (excluding password hash)."""
    if 'user_id' not in session:
        return None
    if hasattr(g, '_current_user'):
        return g._current_user
    conn = get_db()
    try:
        user = conn.execute(
            f"SELECT {SAFE_USER_COLS} FROM users WHERE id=?",
            (session['user_id'],)
        ).fetchone()
    finally:
        conn.close()
    g._current_user = user
    return user


@app.context_processor
def inject_user():
    return dict(current_user=fetch_current_user(), csrf_token=get_csrf_token)

# ──────────────────────────────────────────────────────────────────────────────
# Auth & RBAC Decorators
# ──────────────────────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = fetch_current_user()
        if not user:
            session.clear()
            return redirect(url_for('login'))
        # Keep session role synchronized with database
        session['role'] = user['role'] or 'student'
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = fetch_current_user()
        if not user:
            session.clear()
            return redirect(url_for('login'))
        if (user['role'] or 'student') != 'admin':
            flash('Administrator access required.', 'error')
            return redirect(url_for('dashboard'))
        session['role'] = 'admin'
        return f(*args, **kwargs)
    return decorated

def get_unread_count(user_id):
    conn = get_db()
    count = conn.execute(
        "SELECT COUNT(*) FROM notifications WHERE user_id=? AND is_read=0", (user_id,)
    ).fetchone()[0]
    conn.close()
    return count

def send_notification(user_id, message, ntype='info', conn=None, target_url=None):
    close_conn = False
    if conn is None:
        conn = get_db()
        close_conn = True

    safe_target = target_url if is_safe_redirect_url(target_url) else None
    conn.execute(
        "INSERT INTO notifications (user_id, message, type, target_url) VALUES (?,?,?,?)",
        (user_id, message, ntype, safe_target)
    )
    
    if close_conn:
        conn.commit()
        conn.close()

# ──────────────────────────────────────────────────────────────────────────────
# Auth Routes
# ──────────────────────────────────────────────────────────────────────────────
def mask_email(email):
    """Mask an email address for UI confirmation (e.g. '24ec001@vvpedulink.ac.in' -> '24***@vvpedulink.ac.in')."""
    text = (email or '').strip()
    if '@' not in text:
        return 'your registered college email'
    local, domain = text.split('@', 1)
    if len(local) <= 2:
        masked_local = local[0] + '***'
    else:
        masked_local = local[:2] + '***'
    return f"{masked_local}@{domain}"


@app.route('/', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    error = None
    not_registered = False
    entered_roll = ''
    if request.method == 'POST':
        roll   = clean_text(request.form.get('roll_number', ''), 32).upper()
        entered_roll = roll
        passwd = request.form.get('password', '')
        ip_addr = request.remote_addr or 'unknown'
        rl_key = f"login:{ip_addr}:{roll}"

        if is_rate_limited(rl_key, max_attempts=8, window_seconds=300) or is_rate_limited(f"login_ip:{ip_addr}", max_attempts=25, window_seconds=300):
            return render_template('login.html', error='Too many failed login attempts. Please wait 5 minutes and try again.'), 429

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE UPPER(roll_number)=?", (roll,)
        ).fetchone()

        if not user:
            conn.close()
            record_attempt(rl_key)
            record_attempt(f"login_ip:{ip_addr}")
            not_registered = True
            error = f'Roll number {roll} is not registered. Please register first.'
        elif verify_password(user['password'], passwd):
            clear_attempts(rl_key)
            # Transparently upgrade legacy plaintext password to secure hash
            if not is_password_hashed(user['password']):
                conn.execute("UPDATE users SET password=? WHERE id=?", (hash_password(passwd), user['id']))

            # Prevent session fixation
            session.clear()
            session.permanent = (request.form.get('remember') == 'on')
            session['user_id']     = user['id']
            session['roll_number'] = user['roll_number']
            session['name']        = user['name']
            session['role']        = user['role'] if 'role' in user.keys() else 'student'
            session['csrf_token']  = secrets.token_hex(32)

            conn.execute("INSERT INTO login_logs (user_id, ip_address) VALUES (?,?)", (user['id'], ip_addr))
            log_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            session['log_id'] = log_id
            conn.commit()
            conn.close()
            return redirect(url_for('dashboard'))
        else:
            conn.close()
            record_attempt(rl_key)
            record_attempt(f"login_ip:{ip_addr}")
            error = 'Incorrect password. Please try again.'

    return render_template('login.html', error=error, not_registered=not_registered, entered_roll=entered_roll)

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    error = None
    success = None
    not_registered = False
    entered_roll = ''
    if request.method == 'POST':
        roll = clean_text(request.form.get('roll_number', ''), 32).upper()
        entered_roll = roll
        rl_key = f"forgot:{request.remote_addr or 'unknown'}"

        if is_rate_limited(rl_key, max_attempts=6, window_seconds=600):
            return render_template('forgot_password.html',
                                   error='Too many reset requests. Please wait a few minutes and try again.',
                                   success=None,
                                   not_registered=False,
                                   entered_roll=entered_roll), 429
        record_attempt(rl_key)

        if not roll:
            error = 'Please enter your Roll Number.'
            return render_template('forgot_password.html', error=error, success=success,
                                   not_registered=False, entered_roll=entered_roll)

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE UPPER(roll_number)=?",
            (roll,)
        ).fetchone()

        if not user:
            conn.close()
            not_registered = True
            error = f'Roll number {roll} is not registered. Please register first.'
            return render_template('forgot_password.html', error=error, success=None,
                                   not_registered=not_registered, entered_roll=entered_roll)

        expiry_minutes = int(os.environ.get('RESET_TOKEN_EXPIRY_MINUTES', '30') or 30)
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_reset_token(raw_token)
        expires_at = (datetime.utcnow() + timedelta(minutes=expiry_minutes)).strftime('%Y-%m-%d %H:%M:%S')

        # Invalidate any earlier unused reset links for this user
        conn.execute(
            "UPDATE password_reset_tokens SET used=1 WHERE user_id=? AND used=0",
            (user['id'],)
        )
        conn.execute(
            "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES (?,?,?)",
            (user['id'], token_hash, expires_at)
        )
        conn.commit()

        reset_url = url_for('reset_password', token=raw_token, _external=True)
        subject = "Password Reset Request – VVP Campus Lost & Found Portal"
        text_body = (
            f"Hello {user['name']},\n\n"
            f"We received a password reset request for your account ({user['roll_number']}).\n"
            f"Click the link below to set a new password (valid for {expiry_minutes} minutes):\n\n"
            f"{reset_url}\n\n"
            f"If you did not request this, you can safely ignore this email."
        )
        safe_user_name = html_escape(user['name'])
        safe_user_roll = html_escape(user['roll_number'])
        safe_reset_url = html_escape(reset_url)
        html_body = f"""
        <div style="font-family:Roboto,Arial,sans-serif;max-width:520px;margin:0 auto;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
          <div style="background:#2a6db5;color:#fff;padding:18px 24px;">
            <h2 style="margin:0;font-size:18px;">V.V.P. – CENA | Lost &amp; Found Portal</h2>
            <p style="margin:4px 0 0;font-size:12px;opacity:0.9;">Password Reset Request</p>
          </div>
          <div style="padding:24px;color:#333;font-size:14px;line-height:1.6;">
            <p>Hello <strong>{safe_user_name}</strong>,</p>
            <p>We received a request to reset the password for Roll Number <strong>{safe_user_roll}</strong>.</p>
            <p style="text-align:center;margin:24px 0;">
              <a href="{safe_reset_url}" style="background:#2a6db5;color:#fff;text-decoration:none;padding:12px 24px;border-radius:5px;font-weight:700;display:inline-block;">
                Reset My Password
              </a>
            </p>
            <p style="font-size:12px;color:#666;">Or copy and paste this link into your browser:</p>
            <p style="font-size:12px;word-break:break-all;color:#2a6db5;">{safe_reset_url}</p>
            <p style="font-size:12px;color:#666;margin-top:16px;">This link will expire in <strong>{expiry_minutes} minutes</strong> and can only be used once. If you didn't request this, please ignore this email.</p>
          </div>
        </div>
        """
        send_email(user['email'], subject, html_body, text_body)
        masked = mask_email(user['email'])
        conn.close()

        success = (
            f"A password reset link has been sent to your registered college email ({masked}). "
            f"Please check your inbox (and spam folder). The link expires in {expiry_minutes} minutes."
        )

    return render_template('forgot_password.html', error=error, success=success,
                           not_registered=not_registered, entered_roll=entered_roll)


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    rl_key = f"reset:{request.remote_addr or 'unknown'}"
    if request.method == 'POST':
        if is_rate_limited(rl_key, max_attempts=10, window_seconds=600):
            return render_template('reset_password.html', invalid=True,
                                   error='Too many attempts. Please wait a few minutes.'), 429
        record_attempt(rl_key)
    conn = get_db()
    token_hash = hash_reset_token(token)
    now_str = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')

    token_row = conn.execute(
        """SELECT t.*, u.roll_number, u.name, u.email
           FROM password_reset_tokens t
           JOIN users u ON t.user_id = u.id
           WHERE t.token_hash=? AND t.used=0 AND t.expires_at > ?""",
        (token_hash, now_str)
    ).fetchone()

    if not token_row:
        conn.close()
        return render_template(
            'reset_password.html',
            invalid=True,
            error='This password reset link is invalid, expired, or has already been used.'
        )

    error = None
    if request.method == 'POST':
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        if len(new_password) < 6:
            error = 'New password must be at least 6 characters long.'
        elif new_password != confirm_password:
            error = 'New password and confirm password do not match.'
        else:
            conn.execute(
                "UPDATE users SET password=? WHERE id=?",
                (hash_password(new_password), token_row['user_id'])
            )
            conn.execute(
                "UPDATE password_reset_tokens SET used=1 WHERE user_id=?",
                (token_row['user_id'],)
            )
            send_notification(
                token_row['user_id'],
                "Security Alert: Your password was successfully reset via email link.",
                'security',
                conn=conn,
                target_url='/profile#change-password'
            )
            conn.commit()
            conn.close()
            flash('Password reset successful! Please login with your new password.')
            return redirect(url_for('login'))

    conn.close()
    return render_template(
        'reset_password.html',
        invalid=False,
        error=error,
        roll_number=token_row['roll_number']
    )


@app.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'GET':
        return redirect(url_for('profile') + '#change-password')

    rl_key = f"chgpw:{session['user_id']}"
    if is_rate_limited(rl_key, max_attempts=8, window_seconds=600):
        flash('Too many password change attempts. Please wait a few minutes.', 'error')
        return redirect(url_for('profile') + '#change-password'), 429
    record_attempt(rl_key)

    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')

    if not current_password or not new_password or not confirm_password:
        flash('All password fields are required.', 'error')
        return redirect(url_for('profile') + '#change-password')

    if len(new_password) < 6:
        flash('New password must be at least 6 characters long.', 'error')
        return redirect(url_for('profile') + '#change-password')

    if new_password != confirm_password:
        flash('New password and confirm password do not match.', 'error')
        return redirect(url_for('profile') + '#change-password')

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    if not user or not verify_password(user['password'], current_password):
        conn.close()
        flash('Current password is incorrect.', 'error')
        return redirect(url_for('profile') + '#change-password')

    if verify_password(user['password'], new_password):
        conn.close()
        flash('New password must be different from your current password.', 'error')
        return redirect(url_for('profile') + '#change-password')

    conn.execute(
        "UPDATE users SET password=? WHERE id=?",
        (hash_password(new_password), session['user_id'])
    )
    send_notification(
        session['user_id'],
        "Security Alert: Your account password was changed successfully.",
        'security',
        conn=conn,
        target_url='/profile#change-password'
    )
    conn.commit()
    conn.close()

    flash('Password changed successfully!')
    return redirect(url_for('profile') + '#change-password')



@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        if is_rate_limited(f"reg:{request.remote_addr or 'unknown'}", max_attempts=6, window_seconds=900):
            return render_template('register.html', error='Too many registration attempts. Please try again later.'), 429
        record_attempt(f"reg:{request.remote_addr or 'unknown'}")

        roll   = clean_text(request.form.get('roll_number', ''), 32).upper()
        first_name = clean_text(request.form.get('first_name', ''), 60)
        last_name = clean_text(request.form.get('last_name', ''), 60)
        name = f"{first_name} {last_name}".strip()
        email  = clean_text(request.form.get('email', ''), 160).lower()
        dept   = clean_text(request.form.get('department', ''), 30)
        year   = clean_text(request.form.get('year', ''), 20)
        current_sem = clean_text(request.form.get('current_sem', ''), 10)
        gender = clean_text(request.form.get('gender', ''), 20)
        dob = clean_text(request.form.get('dob', ''), 20)
        mobile_no = clean_text(request.form.get('mobile_no', ''), 25)
        enrollment_no = clean_text(request.form.get('enrollment_no', ''), 40)
        course_type = clean_text(request.form.get('course_type', ''), 10)
        academic_year_start = clean_text(request.form.get('academic_year_start', ''), 10)
        academic_year_end = clean_text(request.form.get('academic_year_end', ''), 10)
        passwd = request.form.get('password', '')

        required_fields = [roll, first_name, last_name, email, dept, year, current_sem, gender, dob, mobile_no, enrollment_no, course_type, academic_year_start, academic_year_end, passwd]
        if not all(required_fields):
            return render_template('register.html', error='All fields are required.')
            
        if not email.endswith('@vvpedulink.ac.in'):
            return render_template('register.html', error='Email must end with @vvpedulink.ac.in')

        if len(passwd) < 6:
            return render_template('register.html', error='Password must be at least 6 characters long.')

        conn = get_db()
        existing = conn.execute(
            "SELECT id FROM users WHERE roll_number=? OR email=?", (roll, email)
        ).fetchone()

        if existing:
            conn.close()
            return render_template('register.html', error='Roll number or email already registered.')

        conn.execute(
            """INSERT INTO users (roll_number, name, first_name, last_name, email, department, year, current_sem, gender, dob, mobile_no, enrollment_no, password, course_type, academic_year_start, academic_year_end) 
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (roll, name, first_name, last_name, email, dept, year, current_sem, gender, dob, mobile_no, enrollment_no, hash_password(passwd), course_type, academic_year_start, academic_year_end)
        )
        conn.commit()
        conn.close()

        flash('Registration successful! Please login.')
        return redirect(url_for('login'))

    return render_template('register.html')



@app.route('/logout')
def logout():
    log_id = session.get('log_id')
    if log_id:
        conn = get_db()
        try:
            conn.execute("UPDATE login_logs SET logout_time=CURRENT_TIMESTAMP WHERE id=?", (log_id,))
            conn.commit()
        finally:
            conn.close()
    session.clear()
    return redirect(url_for('login'))


# ──────────────────────────────────────────────────────────────────────────────
# Main Pages
# ──────────────────────────────────────────────────────────────────────────────
@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    recent_lost  = conn.execute(
        "SELECT l.*, u.name, u.roll_number FROM lost_items l JOIN users u ON l.user_id=u.id WHERE l.status='active' ORDER BY l.created_at DESC LIMIT 5"
    ).fetchall()
    recent_found = conn.execute(
        "SELECT f.*, u.name, u.roll_number FROM found_items f JOIN users u ON f.user_id=u.id WHERE f.status='active' ORDER BY f.created_at DESC LIMIT 5"
    ).fetchall()
    stats = {
        'total_lost':    conn.execute("SELECT COUNT(*) FROM lost_items  WHERE status='active'").fetchone()[0],
        'total_found':   conn.execute("SELECT COUNT(*) FROM found_items WHERE status='active'").fetchone()[0],
        'total_resolved':conn.execute("SELECT COUNT(*) FROM lost_items  WHERE status='resolved'").fetchone()[0],
    }
    notif_count = get_unread_count(session['user_id'])
    # User report count for stats
    report_count = conn.execute("SELECT COUNT(*) FROM lost_items WHERE user_id=?", (session['user_id'],)).fetchone()[0]
    report_count += conn.execute("SELECT COUNT(*) FROM found_items WHERE user_id=?", (session['user_id'],)).fetchone()[0]
    session['report_count'] = report_count

    # Admin-specific system metrics
    admin_stats = None
    if session.get('role') == 'admin':
        admin_stats = {
            'total_users':    conn.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],
            'active_alerts':  conn.execute("SELECT COUNT(*) FROM notifications WHERE type='broadcast' AND is_read=0").fetchone()[0],
            'total_messages': conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
        }

    conn.close()
    return render_template('dashboard.html',
                           recent_lost=recent_lost,
                           recent_found=recent_found,
                           stats=stats,
                           admin_stats=admin_stats,
                           notif_count=notif_count)


@app.route('/report-lost', methods=['GET', 'POST'])
@login_required
def report_lost():
    if request.method == 'POST':
        if is_rate_limited(f"report:{session['user_id']}", max_attempts=15, window_seconds=600):
            return render_template('report_lost.html', error='Too many reports submitted recently. Please wait a few minutes.',
                                   notif_count=get_unread_count(session['user_id'])), 429
        record_attempt(f"report:{session['user_id']}")

        title  = clean_text(request.form.get('title', ''), 160)
        desc   = clean_text(request.form.get('description', ''), 2000)
        cat    = clean_text(request.form.get('category', ''), 60)
        loc    = clean_text(request.form.get('location', ''), 200)
        date_l = clean_text(request.form.get('date_lost', ''), 20)
        cont   = clean_text(request.form.get('contact', ''), 160)
        report_to_admin = request.form.get('report_to_admin') == '1'

        if not all([title, desc, cat, loc, date_l, cont]):
            return render_template('report_lost.html', error='All fields are required.',
                                   notif_count=get_unread_count(session['user_id']))

        analysis = analyze_item_sensitivity(title, desc, cat, loc)
        if report_to_admin:
            is_valuable = 1
            alert_source = 'user'
            ai_reason = analysis['reason'] if analysis['is_flagged'] else 'Manually flagged by reporter as valuable/confidential'
        elif analysis['is_flagged']:
            is_valuable = 1
            alert_source = 'ai'
            ai_reason = analysis['reason']
        else:
            is_valuable = 0
            alert_source = None
            ai_reason = None

        # Validate and save uploaded photos securely (only genuine JPG/JPEG, max 5 MB each)
        item_file = request.files.get('item_photo')
        loc_file = request.files.get('location_photo')
        item_photo = save_jpeg_upload(item_file, app.config['ITEM_UPLOAD_FOLDER'], f"{session['roll_number']}_lost_item", ITEM_PHOTO_MAX_BYTES)
        if item_photo == 'invalid_type':
            return render_template('report_lost.html',
                                   error='Only JPG and JPEG photo files are allowed.',
                                   notif_count=get_unread_count(session['user_id']))
        if item_photo == 'too_large':
            return render_template('report_lost.html',
                                   error='Item photo must be 5 MB or smaller.',
                                   notif_count=get_unread_count(session['user_id']))
        location_photo = save_jpeg_upload(loc_file, app.config['ITEM_UPLOAD_FOLDER'], f"{session['roll_number']}_lost_loc", ITEM_PHOTO_MAX_BYTES)
        if location_photo == 'invalid_type':
            return render_template('report_lost.html',
                                   error='Only JPG and JPEG photo files are allowed.',
                                   notif_count=get_unread_count(session['user_id']))
        if location_photo == 'too_large':
            return render_template('report_lost.html',
                                   error='Location photo must be 5 MB or smaller.',
                                   notif_count=get_unread_count(session['user_id']))

        conn = get_db()
        
        cur = conn.execute(
            """INSERT INTO lost_items
               (user_id, title, description, category, location, date_lost, contact,
                item_photo, location_photo, is_valuable, admin_alert_source, ai_risk_reason, ai_risk_score)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (session['user_id'], title, desc, cat, loc, date_l, cont,
             item_photo, location_photo, is_valuable, alert_source, ai_reason, analysis['score'])
        )
        item_id = cur.lastrowid

        if is_valuable:
            notify_admins_valuable_item(
                conn=conn,
                item_type='lost',
                item_id=item_id,
                title=title,
                category=cat,
                location=loc,
                reporter_id=session['user_id'],
                reporter_name=session.get('name', 'Student'),
                reporter_roll=session.get('roll_number', ''),
                source=alert_source,
                ai_reason=ai_reason
            )

        # Alert everyone else in their portal about the new lost report
        broadcast_new_report_alert(
            conn=conn,
            item_type='lost',
            title=title,
            category=cat,
            location=loc,
            reporter_id=session['user_id'],
            reporter_name=session.get('name', 'Student'),
            reporter_roll=session.get('roll_number', ''),
            exclude_admins=bool(is_valuable)
        )

        # Improved AI match: check found items for similarity
        potential_matches = conn.execute(
            "SELECT f.*, u.id AS finder_id, u.name, u.email FROM found_items f JOIN users u ON f.user_id=u.id WHERE f.status='active'"
        ).fetchall()

        for m in potential_matches:
            # Calculate match score
            title_score = calculate_similarity(title, m['title'])
            desc_score = calculate_similarity(desc, m['description'])
            category_match = (cat.lower() == m['category'].lower())
            
            total_score = (title_score * 0.6) + (desc_score * 0.2) + (0.2 if category_match else 0)
            
            if total_score > 0.6:
                send_notification(
                    session['user_id'],
                    f"AI Match: A found item '{m['title']}' might be yours! Contact the finder now.",
                    'match',
                    conn=conn,
                    target_url=f"/chat/found/{m['id']}/{m['finder_id']}"
                )
                # Option to notify finder as well
                send_notification(
                    m['finder_id'],
                    f"AI Match: Your found item '{m['title']}' matches a new lost report '{title}'.",
                    'match',
                    conn=conn,
                    target_url=f"/chat/lost/{item_id}/{session['user_id']}"
                )
                print(f"SIMULATED EMAIL to {m['email']}: Your found item matches a lost report.")

        conn.commit()
        conn.close()

        if alert_source == 'user':
            flash('Lost item reported successfully! Administration has been alerted.')
        else:
            flash('Lost item reported successfully!')
        return redirect(url_for('dashboard'))

    return render_template('report_lost.html',
                           notif_count=get_unread_count(session['user_id']))


@app.route('/report-found', methods=['GET', 'POST'])
@login_required
def report_found():
    if request.method == 'POST':
        if is_rate_limited(f"report:{session['user_id']}", max_attempts=15, window_seconds=600):
            return render_template('report_found.html', error='Too many reports submitted recently. Please wait a few minutes.',
                                   notif_count=get_unread_count(session['user_id'])), 429
        record_attempt(f"report:{session['user_id']}")

        title  = clean_text(request.form.get('title', ''), 160)
        desc   = clean_text(request.form.get('description', ''), 2000)
        cat    = clean_text(request.form.get('category', ''), 60)
        loc    = clean_text(request.form.get('location', ''), 200)
        date_f = clean_text(request.form.get('date_found', ''), 20)
        cont   = clean_text(request.form.get('contact', ''), 160)
        report_to_admin = request.form.get('report_to_admin') == '1'

        if not all([title, desc, cat, loc, date_f, cont]):
            return render_template('report_found.html', error='All fields are required.',
                                   notif_count=get_unread_count(session['user_id']))

        analysis = analyze_item_sensitivity(title, desc, cat, loc)
        if report_to_admin:
            is_valuable = 1
            alert_source = 'user'
            ai_reason = analysis['reason'] if analysis['is_flagged'] else 'Manually flagged by reporter as valuable/confidential'
        elif analysis['is_flagged']:
            is_valuable = 1
            alert_source = 'ai'
            ai_reason = analysis['reason']
        else:
            is_valuable = 0
            alert_source = None
            ai_reason = None

        # Validate and save uploaded photos securely (only genuine JPG/JPEG, max 5 MB each)
        item_file = request.files.get('item_photo')
        loc_file = request.files.get('location_photo')
        item_photo = save_jpeg_upload(item_file, app.config['ITEM_UPLOAD_FOLDER'], f"{session['roll_number']}_found_item", ITEM_PHOTO_MAX_BYTES)
        if item_photo == 'invalid_type':
            return render_template('report_found.html',
                                   error='Only JPG and JPEG photo files are allowed.',
                                   notif_count=get_unread_count(session['user_id']))
        if item_photo == 'too_large':
            return render_template('report_found.html',
                                   error='Item photo must be 5 MB or smaller.',
                                   notif_count=get_unread_count(session['user_id']))
        location_photo = save_jpeg_upload(loc_file, app.config['ITEM_UPLOAD_FOLDER'], f"{session['roll_number']}_found_loc", ITEM_PHOTO_MAX_BYTES)
        if location_photo == 'invalid_type':
            return render_template('report_found.html',
                                   error='Only JPG and JPEG photo files are allowed.',
                                   notif_count=get_unread_count(session['user_id']))
        if location_photo == 'too_large':
            return render_template('report_found.html',
                                   error='Location photo must be 5 MB or smaller.',
                                   notif_count=get_unread_count(session['user_id']))

        conn = get_db()
        
        cur = conn.execute(
            """INSERT INTO found_items
               (user_id, title, description, category, location, date_found, contact,
                item_photo, location_photo, is_valuable, admin_alert_source, ai_risk_reason, ai_risk_score)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (session['user_id'], title, desc, cat, loc, date_f, cont,
             item_photo, location_photo, is_valuable, alert_source, ai_reason, analysis['score'])
        )
        item_id = cur.lastrowid

        if is_valuable:
            notify_admins_valuable_item(
                conn=conn,
                item_type='found',
                item_id=item_id,
                title=title,
                category=cat,
                location=loc,
                reporter_id=session['user_id'],
                reporter_name=session.get('name', 'Student'),
                reporter_roll=session.get('roll_number', ''),
                source=alert_source,
                ai_reason=ai_reason
            )

        # Alert everyone else in their portal about the new found report
        broadcast_new_report_alert(
            conn=conn,
            item_type='found',
            title=title,
            category=cat,
            location=loc,
            reporter_id=session['user_id'],
            reporter_name=session.get('name', 'Student'),
            reporter_roll=session.get('roll_number', ''),
            exclude_admins=bool(is_valuable)
        )

        # Improved AI match: check lost items for similarity
        potential_matches = conn.execute(
            "SELECT l.*, u.id AS owner_id, u.name, u.email FROM lost_items l JOIN users u ON l.user_id=u.id WHERE l.status='active'"
        ).fetchall()

        for m in potential_matches:
            # Calculate match score based on title and category
            title_score = calculate_similarity(title, m['title'])
            desc_score = calculate_similarity(desc, m['description'])
            category_match = (cat.lower() == m['category'].lower())
            
            # Weighted score: title is most important
            total_score = (title_score * 0.6) + (desc_score * 0.2) + (0.2 if category_match else 0)
            
            if total_score > 0.6: # Threshold for match
                send_notification(
                    m['owner_id'],
                    f"AI Match: A found item '{title}' might be yours! Check details now.",
                    'match',
                    conn=conn,
                    target_url=f"/chat/found/{item_id}/{session['user_id']}"
                )
                # Simulate Email Alert
                print(f"SIMULATED EMAIL to {m['email']}: Potential match found for your lost '{m['title']}'.")

        conn.commit()
        conn.close()

        if alert_source == 'user':
            flash('Found item reported successfully! Administration has been alerted.')
        else:
            flash('Found item reported successfully! Owners have been notified if a match was found.')
        return redirect(url_for('dashboard'))

    return render_template('report_found.html',
                           notif_count=get_unread_count(session['user_id']))


@app.route('/search')
@login_required
def search():
    query    = request.args.get('q', '').strip()
    category = request.args.get('category', '')
    item_type = request.args.get('type', 'all')

    conn = get_db()
    lost_items  = []
    found_items = []

    base_lost  = "SELECT l.*, u.name, u.roll_number FROM lost_items  l JOIN users u ON l.user_id=u.id WHERE l.status='active'"
    base_found = "SELECT f.*, u.name, u.roll_number FROM found_items f JOIN users u ON f.user_id=u.id WHERE f.status='active'"

    filters, params = [], []
    if query:
        filters.append("(LOWER(l.title) LIKE ? OR LOWER(l.description) LIKE ? OR LOWER(l.location) LIKE ?)")
        params += [f'%{query.lower()}%'] * 3
    if category:
        filters.append("l.category=?")
        params.append(category)

    if item_type in ('all', 'lost'):
        q = base_lost
        if filters:
            q += ' AND ' + ' AND '.join(f.replace('l.', 'l.') for f in filters)
        q += ' ORDER BY l.created_at DESC'
        lost_items = conn.execute(q, params).fetchall()

    fparams, ffilters = [], []
    if query:
        ffilters.append("(LOWER(f.title) LIKE ? OR LOWER(f.description) LIKE ? OR LOWER(f.location) LIKE ?)")
        fparams += [f'%{query.lower()}%'] * 3
    if category:
        ffilters.append("f.category=?")
        fparams.append(category)

    if item_type in ('all', 'found'):
        q = base_found
        if ffilters:
            q += ' AND ' + ' AND '.join(ffilters)
        q += ' ORDER BY f.created_at DESC'
        found_items = conn.execute(q, fparams).fetchall()

    conn.close()

    categories = ['Electronics', 'Bags', 'ID/Cards', 'Clothing', 'Books', 'Keys', 'Wallet/Purse', 'Other']
    return render_template('search.html',
                           lost_items=lost_items,
                           found_items=found_items,
                           query=query,
                           category=category,
                           item_type=item_type,
                           categories=categories,
                           notif_count=get_unread_count(session['user_id']))


@app.route('/notifications')
@login_required
def notifications():
    conn = get_db()
    notifs = conn.execute(
        "SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC",
        (session['user_id'],)
    ).fetchall()
    conn.execute(
        "UPDATE notifications SET is_read=1 WHERE user_id=?",
        (session['user_id'],)
    )
    conn.commit()
    conn.close()
    return render_template('notifications.html',
                           notifications=notifs,
                           notif_count=0)


@app.route('/my-items')
@login_required
def my_items():
    conn = get_db()
    my_lost  = conn.execute(
        "SELECT * FROM lost_items  WHERE user_id=? ORDER BY created_at DESC",
        (session['user_id'],)
    ).fetchall()
    my_found = conn.execute(
        "SELECT * FROM found_items WHERE user_id=? ORDER BY created_at DESC",
        (session['user_id'],)
    ).fetchall()
    conn.close()
    return render_template('my_items.html',
                           my_lost=my_lost,
                           my_found=my_found,
                           notif_count=get_unread_count(session['user_id']))

@app.route('/user/edit_item/<item_type>/<int:item_id>', methods=['GET', 'POST'])
@login_required
def user_edit_item(item_type, item_id):
    if not validate_item_type(item_type):
        abort(404)
    conn = get_db()
    table = 'lost_items' if item_type == 'lost' else 'found_items'
    item = conn.execute(f"SELECT * FROM {table} WHERE id=? AND user_id=?", (item_id, session['user_id'])).fetchone()
    if not item:
        conn.close()
        flash('Item not found or unauthorized.', 'error')
        return redirect(url_for('my_items'))
        
    if request.method == 'POST':
        new_item_type = request.form.get('new_item_type', item_type)
        if not validate_item_type(new_item_type):
            new_item_type = item_type
        title = clean_text(request.form.get('title', ''), 160)
        description = clean_text(request.form.get('description', ''), 2000)
        category = clean_text(request.form.get('category', ''), 60)
        location = clean_text(request.form.get('location', ''), 200)
        contact = clean_text(request.form.get('contact', ''), 160)
        
        if new_item_type != item_type:
            new_table = 'lost_items' if new_item_type == 'lost' else 'found_items'
            date_col = 'date_lost' if new_item_type == 'lost' else 'date_found'
            old_date_col = 'date_lost' if item_type == 'lost' else 'date_found'
            conn.execute(f'''
                INSERT INTO {new_table}
                    (user_id, title, description, category, location, {date_col}, contact,
                     item_photo, location_photo, status, is_valuable, admin_alert_source,
                     ai_risk_reason, ai_risk_score, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (item['user_id'], title, description, category, location, item[old_date_col], contact,
                  item['item_photo'], item['location_photo'], item['status'], item['is_valuable'],
                  item['admin_alert_source'], item['ai_risk_reason'], item['ai_risk_score'], item['created_at']))
            conn.execute(f"DELETE FROM {table} WHERE id=?", (item_id,))
        else:
            conn.execute(f'''
                UPDATE {table} SET title=?, description=?, category=?, location=?, contact=? WHERE id=?
            ''', (title, description, category, location, contact, item_id))
        conn.commit()
        conn.close()
        flash('Item details updated successfully!')
        return redirect(url_for('my_items'))
        
    conn.close()
    return render_template('edit_item.html', item=item, item_type=item_type)

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    conn = get_db()
    if request.method == 'POST':
        address = clean_text(request.form.get('address', ''), 300)
        phone_no = clean_text(request.form.get('phone_no', ''), 30)
        gender = clean_text(request.form.get('gender', ''), 20)
        category = clean_text(request.form.get('category', ''), 40)
        current_sem = clean_text(request.form.get('current_sem', ''), 10)
        
        profile_pic_filename = None
        if 'profile_pic' in request.files:
            file = request.files['profile_pic']
            if file and file.filename != '':
                saved = save_jpeg_upload(file, app.config['UPLOAD_FOLDER'], session['roll_number'], PROFILE_PIC_MAX_BYTES, max_dim=512)
                if saved == 'invalid_type':
                    flash('Only JPG and JPEG photo files are allowed.', 'error')
                    conn.close()
                    return redirect(url_for('profile'))
                if saved == 'too_large':
                    flash('Profile photo must be 2 MB or smaller.', 'error')
                    conn.close()
                    return redirect(url_for('profile'))
                profile_pic_filename = saved

        if profile_pic_filename:
            conn.execute('''
                UPDATE users SET address=?, phone_no=?, gender=?, category=?, current_sem=?, profile_pic=? WHERE id=?
            ''', (address, phone_no, gender, category, current_sem, profile_pic_filename, session['user_id']))
        else:
            conn.execute('''
                UPDATE users SET address=?, phone_no=?, gender=?, category=?, current_sem=? WHERE id=?
            ''', (address, phone_no, gender, category, current_sem, session['user_id']))
            
        conn.commit()
        flash('Profile updated successfully!')
        
    user = conn.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    
    # Fetch last 5 login sessions for current user
    login_history = conn.execute("""
        SELECT * FROM login_logs 
        WHERE user_id=? 
        ORDER BY login_time DESC LIMIT 5
    """, (session['user_id'],)).fetchall()
    
    conn.close()
    return render_template('profile.html', user=user, login_history=login_history, notif_count=get_unread_count(session['user_id']))

@app.route('/history/login')
@login_required
def full_login_history():
    selected_month = request.args.get('month', '')
    conn = get_db()
    
    query = "SELECT * FROM login_logs WHERE user_id=? "
    params = [session['user_id']]
    
    if selected_month:
        query += " AND strftime('%m', login_time) = ?"
        params.append(selected_month)
        
    query += " ORDER BY login_time DESC"
    
    logs = conn.execute(query, params).fetchall()
    conn.close()
    return render_template('login_history.html', logs=logs, selected_month=selected_month, notif_count=get_unread_count(session['user_id']))

@app.route('/mark-resolved/<item_type>/<int:item_id>', methods=['POST'])
@login_required
def mark_resolved(item_type, item_id):
    if not validate_item_type(item_type):
        abort(404)
    handover_roll = clean_text(request.form.get('handover_roll', ''), 32).upper() or None
    handover_note = clean_text(request.form.get('handover_note', ''), 500) or None
    resolved_by = session.get('roll_number', '')

    conn = get_db()
    table = 'lost_items' if item_type == 'lost' else 'found_items'
    if session.get('role') == 'admin':
        item = conn.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
    else:
        item = conn.execute(f"SELECT * FROM {table} WHERE id=? AND user_id=?",
                            (item_id, session['user_id'])).fetchone()

    if not item:
        conn.close()
        flash('Item not found or unauthorized.', 'error')
        return redirect(url_for('dashboard'))

    conn.execute(
        f"""UPDATE {table}
            SET status='resolved',
                handover_roll=?,
                handover_note=?,
                resolved_at=CURRENT_TIMESTAMP,
                resolved_by=?
            WHERE id=?""",
        (handover_roll, handover_note, resolved_by, item_id)
    )

    # Notify the collecting student if a matching registered account exists
    if handover_roll:
        collector = conn.execute("SELECT id FROM users WHERE UPPER(roll_number)=?", (handover_roll,)).fetchone()
        if collector and collector['id'] != session['user_id']:
            note_txt = f" Note: {handover_note}" if handover_note else ""
            send_notification(
                collector['id'],
                f"Handover Confirmed: '{item['title']}' ({item_type}) was marked handed over to {handover_roll} by {resolved_by}.{note_txt}",
                'info',
                conn=conn,
                target_url='/notifications'
            )

    conn.commit()
    conn.close()
    if handover_roll:
        flash(f'Item marked resolved and handover recorded for {handover_roll}!')
    else:
        flash('Item marked as resolved!')
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        rel = parsed.path + (f'?{parsed.query}' if parsed.query else '')
        if is_safe_redirect_url(rel):
            return redirect(rel)
    return redirect(url_for('dashboard'))


@app.route('/delete-item/<item_type>/<int:item_id>', methods=['POST'])
@login_required
def delete_item(item_type, item_id):
    if not validate_item_type(item_type):
        abort(404)
    conn = get_db()
    table = 'lost_items' if item_type == 'lost' else 'found_items'
    if session.get('role') == 'admin':
        item = conn.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
    else:
        item = conn.execute(f"SELECT * FROM {table} WHERE id=? AND user_id=?",
                            (item_id, session['user_id'])).fetchone()

    if not item:
        conn.close()
        flash('Item not found or unauthorized.', 'error')
        return redirect(url_for('my_items'))

    # Remove uploaded photo files safely
    safe_delete_upload(item['item_photo'], app.config['ITEM_UPLOAD_FOLDER'])
    safe_delete_upload(item['location_photo'], app.config['ITEM_UPLOAD_FOLDER'])

    # Clean up related messages and delete item row
    conn.execute("DELETE FROM messages WHERE item_type=? AND item_id=?", (item_type, item_id))
    conn.execute(f"DELETE FROM {table} WHERE id=?", (item_id,))
    conn.commit()
    conn.close()
    flash('Report withdrawn and deleted successfully.')
    ref = request.referrer
    if ref:
        parsed = urlparse(ref)
        rel = parsed.path + (f'?{parsed.query}' if parsed.query else '')
        if is_safe_redirect_url(rel):
            return redirect(rel)
    return redirect(url_for('my_items'))


@app.route('/admin_dashboard')
@admin_required
def admin_dashboard():
    conn = get_db()
    users = conn.execute(f"SELECT {SAFE_USER_COLS} FROM users").fetchall()
    logs = conn.execute("""
        SELECT l.*, u.name, u.roll_number 
        FROM login_logs l JOIN users u ON l.user_id = u.id 
        ORDER BY l.login_time DESC LIMIT 50
    """).fetchall()
    
    # Active items
    lost_items = conn.execute("SELECT l.*, u.name as reporter, u.roll_number as reporter_roll FROM lost_items l JOIN users u ON l.user_id=u.id WHERE l.status='active' ORDER BY l.created_at DESC").fetchall()
    found_items = conn.execute("SELECT f.*, u.name as reporter, u.roll_number as reporter_roll FROM found_items f JOIN users u ON f.user_id=u.id WHERE f.status='active' ORDER BY f.created_at DESC").fetchall()
    total_messages = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]

    # Resolved / Archived items
    resolved_lost = conn.execute("SELECT l.*, u.name as reporter, u.roll_number as reporter_roll FROM lost_items l JOIN users u ON l.user_id=u.id WHERE l.status='resolved' ORDER BY COALESCE(l.resolved_at, l.created_at) DESC").fetchall()
    resolved_found = conn.execute("SELECT f.*, u.name as reporter, u.roll_number as reporter_roll FROM found_items f JOIN users u ON f.user_id=u.id WHERE f.status='resolved' ORDER BY COALESCE(f.resolved_at, f.created_at) DESC").fetchall()

    resolved_items = []
    monthly_map = defaultdict(lambda: {'lost_resolved': 0, 'found_returned': 0, 'total': 0})

    for item in resolved_lost:
        row = dict(item)
        row['item_type'] = 'lost'
        row['report_date'] = item['date_lost']
        resolved_items.append(row)
        ym = (item['resolved_at'] or item['created_at'] or '')[:7] or 'Unknown'
        monthly_map[ym]['lost_resolved'] += 1
        monthly_map[ym]['total'] += 1

    for item in resolved_found:
        row = dict(item)
        row['item_type'] = 'found'
        row['report_date'] = item['date_found']
        resolved_items.append(row)
        ym = (item['resolved_at'] or item['created_at'] or '')[:7] or 'Unknown'
        monthly_map[ym]['found_returned'] += 1
        monthly_map[ym]['total'] += 1

    resolved_items.sort(key=lambda x: (x.get('resolved_at') or x.get('created_at') or ''), reverse=True)
    monthly_stats = [
        {'month': ym, **vals}
        for ym, vals in sorted(monthly_map.items(), reverse=True)
    ]

    valuable_alerts = []
    for item in lost_items:
        if item['is_valuable']:
            row = dict(item)
            row['item_type'] = 'lost'
            valuable_alerts.append(row)
    for item in found_items:
        if item['is_valuable']:
            row = dict(item)
            row['item_type'] = 'found'
            valuable_alerts.append(row)
    valuable_alerts.sort(key=lambda x: x.get('created_at') or '', reverse=True)

    notif_count = get_unread_count(session['user_id'])
    conn.close()
    return render_template('admin_dashboard.html',
                           users=users,
                           login_logs=logs,
                           lost_items=lost_items,
                           found_items=found_items,
                           valuable_alerts=valuable_alerts,
                           resolved_items=resolved_items,
                           monthly_stats=monthly_stats,
                           total_messages=total_messages,
                           notif_count=notif_count)


@app.route('/admin/export-resolved-csv')
@admin_required
def admin_export_resolved_csv():
    conn = get_db()
    resolved_lost = conn.execute(
        "SELECT l.*, u.name as reporter, u.roll_number as reporter_roll "
        "FROM lost_items l JOIN users u ON l.user_id=u.id "
        "WHERE l.status='resolved' ORDER BY COALESCE(l.resolved_at, l.created_at) DESC"
    ).fetchall()
    resolved_found = conn.execute(
        "SELECT f.*, u.name as reporter, u.roll_number as reporter_roll "
        "FROM found_items f JOIN users u ON f.user_id=u.id "
        "WHERE f.status='resolved' ORDER BY COALESCE(f.resolved_at, f.created_at) DESC"
    ).fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        'Type', 'ID', 'Title', 'Category', 'Location',
        'Reporter Name', 'Reporter Roll', 'Reported Date',
        'Resolved At', 'Resolved By', 'Handed Over To (Roll)',
        'Handover Note', 'Alert Source'
    ])

    combined = []
    for item in resolved_lost:
        combined.append(('Lost', item, item['date_lost']))
    for item in resolved_found:
        combined.append(('Found', item, item['date_found']))
    combined.sort(key=lambda x: (x[1]['resolved_at'] or x[1]['created_at'] or ''), reverse=True)

    for label, item, rep_date in combined:
        writer.writerow([csv_safe(v) for v in [
            label, item['id'], item['title'], item['category'], item['location'],
            item['reporter'], item['reporter_roll'], rep_date,
            item['resolved_at'] or '', item['resolved_by'] or '',
            item['handover_roll'] or '', item['handover_note'] or '',
            item['admin_alert_source'] or ''
        ]])

    filename = f"vvp_resolved_items_{datetime.now().strftime('%Y%m%d')}.csv"
    return Response(
        output.getvalue(),
        mimetype='text/csv; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'}
    )


@app.route('/admin_broadcast', methods=['POST'])
@admin_required
def admin_broadcast():
    message = clean_text(request.form.get('broadcast_message', ''), 500)
    target_course = clean_text(request.form.get('target_course', 'all'), 10)

    # Support multi-select (target_branches / target_batches) + single-select fallback
    raw_branches = request.form.getlist('target_branches') or request.form.getlist('target_branch')
    raw_batches = request.form.getlist('target_batches') or request.form.getlist('target_batch')

    selected_branches = [
        clean_text(b, 30).upper()
        for b in raw_branches
        if b and b.strip().lower() != 'all'
    ]
    selected_branches = list(dict.fromkeys(selected_branches))

    selected_batches = []
    for yr in raw_batches:
        yr_clean = clean_text(yr, 10)
        if yr_clean and yr_clean.lower() != 'all' and yr_clean.isdigit():
            val = int(yr_clean)
            if 2000 <= val <= 2100 and val not in selected_batches:
                selected_batches.append(val)

    if not message:
        flash('Message cannot be empty', 'error')
        return redirect(url_for('admin_dashboard'))

    conn = get_db()

    query = "SELECT id FROM users WHERE role != 'admin'"
    params = []

    if target_course in ('BE', 'DE'):
        query += " AND course_type = ?"
        params.append(target_course)

    if selected_branches:
        placeholders = ','.join(['?'] * len(selected_branches))
        query += f" AND UPPER(department) IN ({placeholders})"
        params.extend(selected_branches)

    if selected_batches:
        placeholders = ','.join(['?'] * len(selected_batches))
        query += f" AND CAST(academic_year_start AS INTEGER) IN ({placeholders})"
        params.extend(selected_batches)

    target_users = conn.execute(query, params).fetchall()

    for user in target_users:
        send_notification(user['id'], f"Admin Broadcast: {message}", 'broadcast', conn=conn, target_url='/dashboard')

    conn.commit()
    conn.close()

    scope_parts = []
    if target_course in ('BE', 'DE'):
        scope_parts.append(f"Course: {target_course}")
    if selected_branches:
        scope_parts.append(f"Branches: {', '.join(selected_branches)}")
    if selected_batches:
        scope_parts.append(f"Batches: {', '.join(str(y) for y in sorted(selected_batches))}")
    scope_txt = f" ({' | '.join(scope_parts)})" if scope_parts else " (All Students)"

    flash(f'Broadcast sent to {len(target_users)} student(s)!{scope_txt}', 'message')
    return redirect(url_for('admin_dashboard'))



@app.route('/admin/edit_user/<int:uid>', methods=['GET', 'POST'])
@admin_required
def admin_edit_user(uid):
    conn = get_db()
    user = conn.execute(f"SELECT {SAFE_USER_COLS} FROM users WHERE id=?", (uid,)).fetchone()
    if not user:
        conn.close()
        abort(404)

    if request.method == 'POST':
        roll_number = clean_text(request.form.get('roll_number', ''), 32).upper() or user['roll_number']
        name = clean_text(request.form.get('name', ''), 120) or user['name']
        email = clean_text(request.form.get('email', ''), 160).lower() or user['email']
        phone_no = clean_text(request.form.get('phone_no', ''), 30)
        current_sem = clean_text(request.form.get('current_sem', ''), 10) or (user['current_sem'] or '')
        password = request.form.get('password', '')

        if password and len(password) < 6:
            flash('New password must be at least 6 characters long.', 'error')
            conn.close()
            return redirect(url_for('admin_edit_user', uid=uid))

        profile_pic_filename = None
        if 'profile_pic' in request.files:
            file = request.files['profile_pic']
            if file and file.filename != '':
                saved = save_jpeg_upload(file, app.config['UPLOAD_FOLDER'], roll_number, PROFILE_PIC_MAX_BYTES, max_dim=512)
                if saved == 'invalid_type':
                    flash('Only JPG and JPEG photo files are allowed.', 'error')
                    conn.close()
                    return redirect(url_for('admin_edit_user', uid=uid))
                if saved == 'too_large':
                    flash('Profile photo must be 2 MB or smaller.', 'error')
                    conn.close()
                    return redirect(url_for('admin_edit_user', uid=uid))
                profile_pic_filename = saved

        try:
            fields = ["roll_number=?", "name=?", "email=?", "phone_no=?", "current_sem=?"]
            params = [roll_number, name, email, phone_no, current_sem]
            if password:
                fields.append("password=?")
                params.append(hash_password(password))
            if profile_pic_filename:
                fields.append("profile_pic=?")
                params.append(profile_pic_filename)
            params.append(uid)
            conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id=?", params)
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            flash('Roll number or email already belongs to another user.', 'error')
            return redirect(url_for('admin_edit_user', uid=uid))
        finally:
            try:
                conn.close()
            except Exception:
                pass
        
        flash('User profile updated successfully!')
        return redirect(url_for('admin_dashboard'))
        
    conn.close()
    return render_template('admin_edit_user.html', user=user)

@app.route('/admin/edit_item/<item_type>/<int:item_id>', methods=['GET', 'POST'])
@admin_required
def admin_edit_item(item_type, item_id):
    if not validate_item_type(item_type):
        abort(404)
    conn = get_db()
    table = 'lost_items' if item_type == 'lost' else 'found_items'
    item = conn.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
    if not item:
        conn.close()
        abort(404)
    if request.method == 'POST':
        new_item_type = request.form.get('new_item_type', item_type)
        if not validate_item_type(new_item_type):
            new_item_type = item_type
        title = clean_text(request.form.get('title', ''), 160)
        description = clean_text(request.form.get('description', ''), 2000)
        category = clean_text(request.form.get('category', ''), 60)
        location = clean_text(request.form.get('location', ''), 200)
        contact = clean_text(request.form.get('contact', ''), 160)
        
        if new_item_type != item_type:
            new_table = 'lost_items' if new_item_type == 'lost' else 'found_items'
            date_col = 'date_lost' if new_item_type == 'lost' else 'date_found'
            old_date_col = 'date_lost' if item_type == 'lost' else 'date_found'
            conn.execute(f'''
                INSERT INTO {new_table}
                    (user_id, title, description, category, location, {date_col}, contact,
                     item_photo, location_photo, status, is_valuable, admin_alert_source,
                     ai_risk_reason, ai_risk_score, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (item['user_id'], title, description, category, location, item[old_date_col], contact,
                  item['item_photo'], item['location_photo'], item['status'], item['is_valuable'],
                  item['admin_alert_source'], item['ai_risk_reason'], item['ai_risk_score'], item['created_at']))
            conn.execute(f"DELETE FROM {table} WHERE id=?", (item_id,))
        else:
            conn.execute(f'''
                UPDATE {table} SET title=?, description=?, category=?, location=?, contact=? WHERE id=?
            ''', (title, description, category, location, contact, item_id))
            
        conn.commit()
        conn.close()
        flash('Item details updated successfully by Admin!')
        return redirect(url_for('admin_dashboard'))
        
    conn.close()
    return render_template('admin_edit_item.html', item=item, item_type=item_type)


@app.route('/chat/<item_type>/<int:item_id>/<int:receiver_id>', methods=['GET', 'POST'])
@login_required
def chat(item_type, item_id, receiver_id):
    if not validate_item_type(item_type):
        abort(404)
    conn = get_db()
    recipient = conn.execute("SELECT * FROM users WHERE id=?", (receiver_id,)).fetchone()
    table = 'lost_items' if item_type == 'lost' else 'found_items'
    item = conn.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
    if not recipient or not item:
        conn.close()
        flash('Conversation or item no longer exists.', 'error')
        return redirect(url_for('message_list'))

    if request.method == 'POST':
        if receiver_id == session['user_id']:
            conn.close()
            flash('You cannot send a message to yourself.', 'error')
            return redirect(url_for('message_list'))
        if is_rate_limited(f"chat:{session['user_id']}", max_attempts=30, window_seconds=120):
            conn.close()
            flash('You are sending messages too quickly. Please slow down.', 'error')
            return redirect(url_for('chat', item_type=item_type, item_id=item_id, receiver_id=receiver_id))
        record_attempt(f"chat:{session['user_id']}")
        content = clean_text(request.form.get('content', ''), 2000)
        if content:
            conn.execute(
                "INSERT INTO messages (sender_id, receiver_id, item_type, item_id, content) VALUES (?,?,?,?,?)",
                (session['user_id'], receiver_id, item_type, item_id, content)
            )
            # Notify receiver with direct link to this exact conversation
            sender_name = session.get('name', 'Someone')
            send_notification(
                receiver_id,
                f"New message from {sender_name} regarding '{item['title']}' ({item_type}).",
                'message',
                conn=conn,
                target_url=f"/chat/{item_type}/{item_id}/{session['user_id']}"
            )
            conn.commit()
        return redirect(url_for('chat', item_type=item_type, item_id=item_id, receiver_id=receiver_id))

    # Fetch messages
    messages = conn.execute("""
        SELECT m.*, u.name as sender_name 
        FROM messages m JOIN users u ON m.sender_id = u.id 
        WHERE ((sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?))
        AND item_type=? AND item_id=?
        ORDER BY timestamp ASC
    """, (session['user_id'], receiver_id, receiver_id, session['user_id'], item_type, item_id)).fetchall()

    notif_count = get_unread_count(session['user_id'])
    conn.close()
    return render_template('chat.html', messages=messages, recipient=recipient, item=item, item_type=item_type, notif_count=notif_count)

@app.route('/messages')
@login_required
def message_list():
    conn = get_db()
    # Find all conversations involving current user
    chats = conn.execute("""
        SELECT DISTINCT 
            CASE WHEN sender_id = ? THEN receiver_id ELSE sender_id END as other_user_id,
            item_type, item_id
        FROM messages 
        WHERE sender_id = ? OR receiver_id = ?
    """, (session['user_id'], session['user_id'], session['user_id'])).fetchall()

    chat_details = []
    for c in chats:
        other_user = conn.execute("SELECT name FROM users WHERE id=?", (c['other_user_id'],)).fetchone()
        table = 'lost_items' if c['item_type'] == 'lost' else 'found_items'
        item = conn.execute(f"SELECT title FROM {table} WHERE id=?", (c['item_id'],)).fetchone()
        if other_user and item:
            chat_details.append({
                'user_id': c['other_user_id'],
                'user_name': other_user['name'],
                'item_type': c['item_type'],
                'item_id': c['item_id'],
                'item_title': item['title']
            })

    conn.close()
    return render_template('messages.html', chats=chat_details)


# ──────────────────────────────────────────────────────────────────────────────
# REST API Endpoints (for frontend JS / external use)
# ──────────────────────────────────────────────────────────────────────────────
@app.route('/api/items', methods=['GET'])
def api_items():
    """Return all active items as JSON (authentication + rate limit required)."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required'}), 401
    if is_rate_limited(f"api:{request.remote_addr}", max_attempts=60, window_seconds=60):
        return jsonify({'error': 'Rate limit exceeded'}), 429
    record_attempt(f"api:{request.remote_addr}")
    conn = get_db()
    lost  = [dict(r) for r in conn.execute(
        "SELECT l.id, l.title, l.category, l.location, l.date_lost  AS date, u.name AS reporter, 'lost'  AS type FROM lost_items  l JOIN users u ON l.user_id=u.id WHERE l.status='active'"
    ).fetchall()]
    found = [dict(r) for r in conn.execute(
        "SELECT f.id, f.title, f.category, f.location, f.date_found AS date, u.name AS reporter, 'found' AS type FROM found_items f JOIN users u ON f.user_id=u.id WHERE f.status='active'"
    ).fetchall()]
    conn.close()
    return jsonify({'lost': lost, 'found': found, 'total': len(lost) + len(found)})


@app.route('/api/search', methods=['GET'])
def api_search():
    """Search items by keyword – returns JSON (authentication + rate limit required)."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required'}), 401
    if is_rate_limited(f"api:{request.remote_addr}", max_attempts=60, window_seconds=60):
        return jsonify({'error': 'Rate limit exceeded'}), 429
    record_attempt(f"api:{request.remote_addr}")
    q = clean_text(request.args.get('q', ''), 100).lower()
    if not q:
        return jsonify({'results': []})

    conn = get_db()
    lost  = [dict(r) for r in conn.execute(
        "SELECT l.id, l.title, l.description, l.category, l.location, 'lost' AS type FROM lost_items l WHERE l.status='active' AND (LOWER(l.title) LIKE ? OR LOWER(l.description) LIKE ?)",
        (f'%{q}%', f'%{q}%')
    ).fetchall()]
    found = [dict(r) for r in conn.execute(
        "SELECT f.id, f.title, f.description, f.category, f.location, 'found' AS type FROM found_items f WHERE f.status='active' AND (LOWER(f.title) LIKE ? OR LOWER(f.description) LIKE ?)",
        (f'%{q}%', f'%{q}%')
    ).fetchall()]
    conn.close()
    return jsonify({'results': lost + found, 'count': len(lost) + len(found)})


@app.route('/api/notify', methods=['POST'])
def api_notify():
    """Send a notification to a specific user (admin only + same-origin check)."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required'}), 401
    if not verify_same_origin():
        return jsonify({'error': 'Cross-origin request denied'}), 403
    user_rec = fetch_current_user()
    if not user_rec or (user_rec['role'] or 'student') != 'admin':
        return jsonify({'error': 'Admin privileges required'}), 403
    if is_rate_limited(f"api_notify:{session['user_id']}", max_attempts=20, window_seconds=60):
        return jsonify({'error': 'Rate limit exceeded'}), 429
    record_attempt(f"api_notify:{session['user_id']}")

    data = request.get_json(silent=True) or {}
    roll    = clean_text(data.get('roll_number', ''), 32).upper()
    message = clean_text(data.get('message', ''), 500)
    target  = data.get('target_url')
    if not roll or not message:
        return jsonify({'error': 'roll_number and message are required'}), 400

    conn = get_db()
    user = conn.execute("SELECT id FROM users WHERE roll_number=?", (roll,)).fetchone()
    if not user:
        conn.close()
        return jsonify({'error': 'User not found'}), 404

    send_notification(user['id'], message, 'manual', conn=conn, target_url=target)
    conn.commit()
    conn.close()
    return jsonify({'success': True, 'message': f'Notification sent to {roll}'})


@app.route('/api/stats', methods=['GET'])
def api_stats():
    """Return portal statistics as JSON (authentication + rate limit required)."""
    if 'user_id' not in session:
        return jsonify({'error': 'Authentication required'}), 401
    if is_rate_limited(f"api:{request.remote_addr}", max_attempts=60, window_seconds=60):
        return jsonify({'error': 'Rate limit exceeded'}), 429
    record_attempt(f"api:{request.remote_addr}")
    conn = get_db()
    stats = {
        'total_lost':     conn.execute("SELECT COUNT(*) FROM lost_items").fetchone()[0],
        'total_found':    conn.execute("SELECT COUNT(*) FROM found_items").fetchone()[0],
        'active_lost':    conn.execute("SELECT COUNT(*) FROM lost_items  WHERE status='active'").fetchone()[0],
        'active_found':   conn.execute("SELECT COUNT(*) FROM found_items WHERE status='active'").fetchone()[0],
        'resolved':       conn.execute("SELECT COUNT(*) FROM lost_items  WHERE status='resolved'").fetchone()[0],
        'total_students': conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
    }
    conn.close()
    return jsonify(stats)


# ──────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True) 
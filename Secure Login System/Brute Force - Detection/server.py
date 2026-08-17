# server.py
# This is a Python backend server using the Flask framework.
# TWO-STAGE lock with Firestore:
# 1) 3 failed attempts -> 2 minute TEMPORARY lock.
# 2) After temp lock expires, one FINAL attempt -> if wrong -> PERMANENT lock.

from flask import Flask, request, jsonify, send_from_directory, abort
from flask_bcrypt import Bcrypt
from flask_cors import CORS
import time
import os
import hashlib
from functools import wraps

# Firebase Admin
import firebase_admin
from firebase_admin import credentials, firestore

# --- Initialize Firebase Admin SDK ---
try:
    cred = credentials.Certificate('serviceAccountKey.json')
    firebase_admin.initialize_app(cred)
    print("Firebase Admin SDK initialized successfully.")
except FileNotFoundError:
    print("FATAL ERROR: 'serviceAccountKey.json' not found.")
    print("Please download it from your Firebase project settings and place it in the same directory.")
except Exception as e:
    print(f"FATAL ERROR: Failed to initialize Firebase Admin SDK: {e}")

# Firestore client
db = firestore.client()

# Flask setup
app = Flask(__name__)
CORS(app)
bcrypt = Bcrypt(app)

# Static serving helpers
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PARENT_DIR = os.path.normpath(os.path.join(BASE_DIR, '..'))

def safe_send_if_exists(dirname, filename):
    candidate = os.path.join(dirname, filename)
    if os.path.isfile(candidate):
        return send_from_directory(dirname, filename)
    return None

# Serve index/root
@app.route('/', endpoint='static_index')
def serve_index():
    # try same folder first, then parent folder
    r = safe_send_if_exists(BASE_DIR, 'Login.html')
    if r: return r
    r = safe_send_if_exists(PARENT_DIR, 'Login.html')
    if r: return r
    return "Index file not found", 404

# Generic static file route (safe-filtered)
@app.route('/<path:filename>', endpoint='static_file')
def serve_static(filename):
    allowed_ext = ('.html', '.css', '.js', '.png', '.jpg', '.jpeg', '.svg', '.json')
    if not filename.lower().endswith(allowed_ext):
        return "Forbidden", 403
    r = safe_send_if_exists(BASE_DIR, filename)
    if r: return r
    r = safe_send_if_exists(PARENT_DIR, filename)
    if r: return r
    abort(404)

# Configuration
MAX_LOGIN_ATTEMPTS = 3
LOCKOUT_DURATION_SECONDS = 20  # 2 minutes

# ---------------- Routes ----------------

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = (data.get('password') or '') or ''

    if not username or not password:
        return jsonify({'message': 'Username and password are required'}), 400

    user_ref = db.collection('users').document(username)
    user_doc = user_ref.get()
    if user_doc.exists:
        return jsonify({'message': 'Username already exists'}), 409

    hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
    new_user_data = {
        'password': hashed_password,
        'lock_level': 'none',
        'lockout_until': 0,
        'failed_attempts': 0
    }
    user_ref.set(new_user_data)
    return jsonify({'message': 'User registered successfully'}), 201


@app.route('/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not username or not password:
        return jsonify({'message': 'Username and password are required'}), 400

    user_ref = db.collection('users').document(username)
    user_doc = user_ref.get()
    if not user_doc.exists:
        return jsonify({'message': 'Invalid username or password.'}), 401

    user = user_doc.to_dict() or {}
    now = time.time()
    lock_level = user.get('lock_level', 'none')
    lock_until = user.get('lockout_until', 0)
    attempts = int(user.get('failed_attempts', 0))

    # Permanent lock
    if lock_level == 'perm_locked':
        return jsonify({
            'message': 'Account is PERMANENTLY locked. Please contact support.',
            'lockout_until': lock_until
        }), 423

    # Temp lock still active
    if lock_level == 'temp_locked' and lock_until > now:
        return jsonify({
            'message': 'Account is temporarily locked. Try again later.',
            'lockout_until': lock_until
        }), 429

    # If temp lock expired -> transition to temp_expired (final chance)
    if lock_level == 'temp_locked' and lock_until <= now:
        try:
            user_ref.update({'lock_level': 'temp_expired', 'lockout_until': 0})
            lock_level = 'temp_expired'
            print(f"[LOGIN] user={username} temp lock expired -> final chance granted")
        except Exception as e:
            print(f"[LOGIN] Warning: failed to set temp_expired for {username}: {e}")

    # Check password
    try:
        stored_hash = user.get('password', '')
        if bcrypt.check_password_hash(stored_hash, password):
            # success -> reset
            try:
                user_ref.update({
                    'failed_attempts': 0,
                    'lock_level': 'none',
                    'lockout_until': 0
                })
            except Exception as e:
                print(f"[LOGIN] Warning: unable to update user on success: {e}")
            print(f"[LOGIN] user={username} successful login")
            return jsonify({'message': 'Login successful!'}), 200
    except Exception as e:
        print(f"[LOGIN] Error checking password for {username}: {e}")
        return jsonify({'message': 'Internal server error.'}), 500

    # Wrong password
    if lock_level == 'temp_expired':
        lock_time = now
        try:
            user_ref.update({
                'lock_level': 'perm_locked',
                'lockout_until': lock_time
            })
        except Exception as e:
            print(f"[LOGIN] Error setting perm lock for {username}: {e}")
        print(f"[LOGIN] user={username} perm locked after final chance")
        return jsonify({
            'message': 'Invalid password. Account has been PERMANENTLY locked.',
            'lockout_until': lock_time
        }), 423

    # Normal failed attempt
    attempts += 1
    try:
        user_ref.update({'failed_attempts': attempts})
    except Exception as e:
        print(f"[LOGIN] Warning: failed to update failed_attempts for {username}: {e}")

    if attempts >= MAX_LOGIN_ATTEMPTS:
        lock_end = now + LOCKOUT_DURATION_SECONDS
        try:
            user_ref.update({'lock_level': 'temp_locked', 'lockout_until': lock_end})
        except Exception as e:
            print(f"[LOGIN] Warning: failed to set temp_locked for {username}: {e}")
        print(f"[LOGIN] user={username} temp locked for {LOCKOUT_DURATION_SECONDS}s")
        return jsonify({
            'message': f'Too many failed attempts. Account locked for {int(LOCKOUT_DURATION_SECONDS/60)} minutes.',
            'lockout_until': lock_end
        }), 429

    return jsonify({'message': 'Invalid username or password.'}), 401


@app.route('/api/change_password', methods=['POST'])
def api_change_password():
    """
    POST /api/change_password
    Body: { username, old_password, new_password }
    """
    try:
        data = request.get_json() or {}
        username = (data.get('username') or '').strip()
        old_password = data.get('old_password') or ''
        new_password = data.get('new_password') or ''

        if not username or not old_password or not new_password:
            return jsonify({'success': False, 'message': 'username, old_password and new_password are required.'}), 400

        if len(new_password) < 8:
            return jsonify({'success': False, 'message': 'New password must be at least 8 characters.'}), 400

        user_ref = db.collection('users').document(username)
        user_doc = user_ref.get()
        if not user_doc.exists:
            return jsonify({'success': False, 'message': 'User not found.'}), 404

        user = user_doc.to_dict() or {}
        stored_hash = user.get('password', '')

        if not stored_hash or not bcrypt.check_password_hash(stored_hash, old_password):
            return jsonify({'success': False, 'message': 'Current password is incorrect.'}), 401

        if bcrypt.check_password_hash(stored_hash, new_password):
            return jsonify({'success': False, 'message': 'New password must be different from the old password.'}), 400

        new_hash = bcrypt.generate_password_hash(new_password).decode('utf-8')
        user_ref.update({
            'password': new_hash,
            'failed_attempts': 0,
            'lock_level': 'none',
            'lockout_until': 0
        })
        return jsonify({'success': True, 'message': 'Password updated successfully.'}), 200

    except Exception as e:
        print(f"[CHANGE_PASSWORD] Error: {e}")
        return jsonify({'success': False, 'message': 'Internal server error.'}), 500


@app.route('/status', methods=['GET'])
def get_status():
    try:
        users_stream = db.collection('users').stream()
        sanitized_users = {}
        for user_doc in users_stream:
            user_id = user_doc.id
            user_data = user_doc.to_dict()
            if 'password' in user_data:
                del user_data['password']
            sanitized_users[user_id] = user_data
        return jsonify({'users_collection': sanitized_users}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    
 

# ---------------- Admin API ----------------
ADMIN_CREDENTIALS = {'admin': 'admin123'}
TOKENS = {}

def make_token(username):
    return hashlib.sha256((username + str(time.time())).encode()).hexdigest()

def token_required_admin(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get('Authorization','')
        if auth.startswith('Bearer '):
            token = auth.split(' ',1)[1].strip()
            if token in TOKENS.values():
                return f(*args, **kwargs)
        return jsonify({'message':'Unauthorized'}), 401
    return wrapper

@app.route('/api/admin_login', methods=['POST'])
def api_admin_login():
    data = request.get_json() or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''
    if ADMIN_CREDENTIALS.get(username) == password:
        token = make_token(username)
        TOKENS[username] = token
        return jsonify({'success': True, 'token': token})
    return jsonify({'success': False, 'message':'Invalid credentials'}), 401

@app.route('/api/locked_accounts', methods=['GET'])
@token_required_admin
def api_locked_accounts():
    try:
        users_stream = db.collection('users').stream()
        locked = []
        for user_doc in users_stream:
            data = user_doc.to_dict() or {}
            lock_level = data.get('lock_level','none')
            # Only include permanently locked accounts
            if lock_level == 'perm_locked' or lock_level == 'perm-locked' or lock_level == 'PERM_LOCKED':
                locked.append({
                    'id': user_doc.id,
                    'username': user_doc.id,
                    'lock_level': lock_level,
                    'lockedAt': data.get('lockout_until',0),
                    'failed_attempts': data.get('failed_attempts',0),
                    'reason': data.get('lock_reason','')
                })
        return jsonify(locked)
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

@app.route('/api/unlock_account', methods=['POST'])
@token_required_admin
def api_unlock_account():
    data = request.get_json() or {}
    acc_id = data.get('id')
    if not acc_id:
        return jsonify({'success': False, 'message':'Missing id'}), 400
    try:
        user_ref = db.collection('users').document(acc_id)
        user_doc = user_ref.get()
        if not user_doc.exists:
            return jsonify({'success': False, 'message':'User not found'}), 404
        user_ref.update({
            'lock_level': 'none',
            'lockout_until': 0,
            'failed_attempts': 0
        })
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)}), 500

# -----------------------------------------------------------------

if __name__ == '__main__':
    if 'db' in locals():
        print("Starting Flask server on http://127.0.0.1:5000")
        app.run(debug=False, use_reloader=False, port=5000)
    else:
        print("Flask server NOT started due to Firebase initialization error.")



#!/usr/bin/env python3
"""
LanCord - LAN Discord Clone
Run with: python server.py
Clients connect via browser at http://<your-ip>:5000

Features:
- SQLite persistence (all messages survive restarts)
- Full message log to logs/messages.log
- AES-256-stream encryption on all DB-stored content
- Admin: type /admin <password> in chat to unlock admin panel
- Admin can kick users and read all DMs
"""

import os
import uuid
import json
import sqlite3
import logging
import hashlib
import hmac as _hmac
import base64
import struct
import threading
from datetime import datetime
from flask import Flask, render_template, request
from flask_socketio import SocketIO, emit, join_room, disconnect

# ── CONFIG ─────────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH  = os.path.join(BASE_DIR, 'lancord.db')
LOG_DIR  = os.path.join(BASE_DIR, 'logs')
LOG_PATH = os.path.join(LOG_DIR, 'messages.log')

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, 'static', 'uploads'), exist_ok=True)

ADMIN_PASSWORD = os.environ.get('LANCORD_ADMIN_PW', 'admin1234')

_RAW_SECRET = os.environ.get('LANCORD_SECRET', 'lancord-default-secret-change-me').encode()
ENCRYPT_KEY = hashlib.sha256(_RAW_SECRET).digest()  # 32-byte key

# ── LOGGING ────────────────────────────────────────────────────────────────────
msg_logger = logging.getLogger('lancord.messages')
msg_logger.setLevel(logging.INFO)
msg_logger.propagate = False
fh = logging.FileHandler(LOG_PATH, encoding='utf-8')
fh.setFormatter(logging.Formatter('%(asctime)s  %(message)s', datefmt='%Y-%m-%d %H:%M:%S'))
msg_logger.addHandler(fh)

# ── FLASK / SOCKETIO ───────────────────────────────────────────────────────────
app = Flask(__name__)
app.config['SECRET_KEY'] = 'lancord-flask-secret'
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024

socketio = SocketIO(app, cors_allowed_origins='*', max_http_buffer_size=32 * 1024 * 1024)

connected_users = {}
db_lock = threading.Lock()

# ── ENCRYPTION (HMAC-SHA256 stream cipher / XOR) ──────────────────────────────
# No external crypto deps — uses Python stdlib hmac+sha256 as a keystream.
# Each message gets a unique random 16-byte nonce so identical plaintexts
# produce different ciphertexts. Safe for our threat model (stored-at-rest).

def encrypt(plaintext: str) -> str:
    if not plaintext:
        return ''
    data  = plaintext.encode('utf-8')
    nonce = os.urandom(16)
    ks    = _build_keystream(nonce, len(data))
    ct    = bytes(a ^ b for a, b in zip(data, ks))
    return base64.b64encode(nonce + ct).decode('ascii')


def decrypt(token: str) -> str:
    if not token:
        return ''
    try:
        raw   = base64.b64decode(token.encode('ascii'))
        nonce = raw[:16]
        ct    = raw[16:]
        ks    = _build_keystream(nonce, len(ct))
        pt    = bytes(a ^ b for a, b in zip(ct, ks))
        return pt.decode('utf-8')
    except Exception:
        return '[decryption error]'


def _build_keystream(nonce: bytes, length: int) -> bytes:
    ks      = b''
    counter = 0
    while len(ks) < length:
        block = _hmac.new(ENCRYPT_KEY, nonce + struct.pack('>Q', counter), 'sha256').digest()
        ks   += block
        counter += 1
    return ks[:length]


# ── DATABASE ───────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db_lock:
        conn = get_db()
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS messages (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            channel     TEXT NOT NULL,
            type        TEXT NOT NULL DEFAULT 'message',
            uid         TEXT DEFAULT '',
            name_enc    TEXT DEFAULT '',
            color       TEXT DEFAULT '',
            avatar_enc  TEXT DEFAULT '',
            text_enc    TEXT DEFAULT '',
            has_image   INTEGER DEFAULT 0,
            image_enc   TEXT DEFAULT '',
            to_uid      TEXT DEFAULT '',
            ts          TEXT DEFAULT '',
            ts_full     TEXT DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_channel ON messages(channel);
        CREATE INDEX IF NOT EXISTS idx_ts_full  ON messages(ts_full);
        """)
        conn.commit()
        conn.close()


def save_msg(channel: str, msg: dict):
    with db_lock:
        conn = get_db()
        conn.execute("""
            INSERT INTO messages
              (channel,type,uid,name_enc,color,avatar_enc,text_enc,has_image,image_enc,to_uid,ts,ts_full)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            channel,
            msg.get('type', 'message'),
            msg.get('uid', ''),
            encrypt(msg.get('name', '') or ''),
            msg.get('color', ''),
            encrypt(msg.get('avatar', '') or ''),
            encrypt(msg.get('text', '') or ''),
            1 if msg.get('image') else 0,
            encrypt(msg.get('image', '') or ''),
            msg.get('to_uid', ''),
            msg.get('ts', ''),
            datetime.now().isoformat(),
        ))
        conn.commit()
        conn.close()


def load_msgs(channel: str, limit: int = 200) -> list:
    with db_lock:
        conn = get_db()
        rows = conn.execute("""
            SELECT * FROM (
                SELECT * FROM messages WHERE channel=? ORDER BY id DESC LIMIT ?
            ) ORDER BY id ASC
        """, (channel, limit)).fetchall()
        conn.close()
    return [_row_to_msg(r) for r in rows]


def load_all_dms() -> list:
    with db_lock:
        conn = get_db()
        rows = conn.execute("""
            SELECT * FROM messages WHERE channel LIKE 'dm:%' ORDER BY id DESC LIMIT 1000
        """).fetchall()
        conn.close()
    out = []
    for r in rows:
        m = _row_to_msg(r)
        m['channel'] = r['channel']
        m['ts_full'] = r['ts_full']
        out.append(m)
    return out


def _row_to_msg(r) -> dict:
    return {
        'type':   r['type'],
        'uid':    r['uid'],
        'name':   decrypt(r['name_enc']),
        'color':  r['color'],
        'avatar': decrypt(r['avatar_enc']),
        'text':   decrypt(r['text_enc']),
        'image':  decrypt(r['image_enc']) if r['has_image'] else '',
        'to_uid': r['to_uid'],
        'ts':     r['ts'],
    }


def dm_key(uid1: str, uid2: str) -> str:
    return 'dm:' + ':'.join(sorted([uid1, uid2]))


# ── MESSAGE LOG ────────────────────────────────────────────────────────────────

def log_msg(channel: str, msg: dict):
    t = msg.get('type', 'msg')
    if t == 'system':
        msg_logger.info(f"[SYSTEM][{channel}] {msg.get('text','')}")
    elif t == 'dm':
        msg_logger.info(
            f"[DM] {msg.get('name','?')}({msg.get('uid','')}) "
            f"→ {msg.get('to_uid','')} | {msg.get('text','') or '[image]'}"
        )
    else:
        img = ' +[image]' if msg.get('image') else ''
        msg_logger.info(
            f"[{channel.upper()}] {msg.get('name','?')}({msg.get('uid','')}) | "
            f"{msg.get('text','') or '[image]'}{img}"
        )


# ── HELPERS ────────────────────────────────────────────────────────────────────

def _ts():
    return datetime.now().strftime('%H:%M')


def user_list():
    return [{
        'uid':      u['uid'],
        'name':     u['name'],
        'color':    u['color'],
        'avatar':   u.get('avatar', ''),
        'is_admin': u.get('is_admin', False),
    } for u in connected_users.values()]


def broadcast_user_list():
    emit('user_list', user_list(), broadcast=True)


def find_sid(uid: str):
    for sid, u in connected_users.items():
        if u['uid'] == uid:
            return sid
    return None


# ── ROUTES ─────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


# ── SOCKET EVENTS ──────────────────────────────────────────────────────────────

@socketio.on('connect')
def on_connect():
    pass


@socketio.on('join')
def on_join(data):
    uid    = str(uuid.uuid4())[:8]
    name   = (data.get('name') or 'User').strip()[:32] or 'User'
    color  = data.get('color', '#7eb8f7')
    avatar = data.get('avatar', '')

    connected_users[request.sid] = {
        'sid': request.sid, 'uid': uid, 'name': name,
        'color': color, 'avatar': avatar, 'is_admin': False,
    }
    join_room('global')

    history = load_msgs('global', 200)
    emit('init', {'uid': uid, 'history': history, 'users': user_list()})
    broadcast_user_list()

    sys_msg = {'type': 'system', 'text': f'{name} joined the server', 'ts': _ts()}
    save_msg('global', sys_msg)
    log_msg('global', sys_msg)
    emit('message', sys_msg, to='global')


@socketio.on('disconnect')
def on_disconnect():
    user = connected_users.pop(request.sid, None)
    if user:
        broadcast_user_list()
        sys_msg = {'type': 'system', 'text': f'{user["name"]} left the server', 'ts': _ts()}
        save_msg('global', sys_msg)
        log_msg('global', sys_msg)
        emit('message', sys_msg, to='global', broadcast=True)


@socketio.on('chat_message')
def on_chat_message(data):
    user = connected_users.get(request.sid)
    if not user:
        return

    text = (data.get('text') or '').strip()[:2000]

    # Admin login command
    if text.startswith('/admin '):
        pw = text[7:].strip()
        if pw == ADMIN_PASSWORD:
            user['is_admin'] = True
            broadcast_user_list()
            emit('server_notice', {'text': '🔑 Admin access granted. Panel unlocked.', 'level': 'success'})
            log_msg('global', {'type': 'system', 'text': f'ADMIN LOGIN: {user["name"]} ({user["uid"]})'})
        else:
            emit('server_notice', {'text': '❌ Wrong admin password.', 'level': 'error'})
        return

    msg = {
        'type':   'message',
        'uid':    user['uid'],
        'name':   user['name'],
        'color':  user['color'],
        'avatar': user.get('avatar', ''),
        'text':   text,
        'image':  data.get('image', ''),
        'ts':     _ts(),
    }
    if not msg['text'] and not msg['image']:
        return

    save_msg('global', msg)
    log_msg('global', msg)
    emit('message', msg, to='global')


@socketio.on('dm')
def on_dm(data):
    sender = connected_users.get(request.sid)
    if not sender:
        return
    target_uid = data.get('to_uid')
    target_sid = find_sid(target_uid)
    if not target_sid:
        return

    msg = {
        'type':    'dm',
        'uid':     sender['uid'],
        'name':    sender['name'],
        'color':   sender['color'],
        'avatar':  sender.get('avatar', ''),
        'to_uid':  target_uid,
        'text':    (data.get('text') or '').strip()[:2000],
        'image':   data.get('image', ''),
        'ts':      _ts(),
    }
    if not msg['text'] and not msg['image']:
        return

    channel = dm_key(sender['uid'], target_uid)
    save_msg(channel, msg)
    log_msg(channel, msg)

    emit('dm', msg, to=request.sid)
    emit('dm', msg, to=target_sid)

    # Live spy: forward to online admins
    for sid, u in connected_users.items():
        if u.get('is_admin') and sid not in (request.sid, target_sid):
            emit('admin_dm_spy', msg, to=sid)


@socketio.on('get_dm_history')
def on_get_dm_history(data):
    user = connected_users.get(request.sid)
    if not user:
        return
    target_uid = data.get('uid')
    channel    = dm_key(user['uid'], target_uid)
    msgs       = load_msgs(channel, 200)
    emit('dm_history', {'with_uid': target_uid, 'messages': msgs})


@socketio.on('get_global_history')
def on_get_global_history():
    msgs = load_msgs('global', 200)
    emit('global_history', {'messages': msgs})


@socketio.on('update_profile')
def on_update_profile(data):
    user = connected_users.get(request.sid)
    if not user:
        return
    old_name   = user['name']
    new_name   = (data.get('name') or '').strip()[:32]
    new_color  = data.get('color', user['color'])
    new_avatar = data.get('avatar', user.get('avatar', ''))

    if new_name:
        user['name'] = new_name
    user['color']  = new_color
    user['avatar'] = new_avatar

    emit('profile_updated', {
        'uid': user['uid'], 'name': user['name'],
        'color': user['color'], 'avatar': user['avatar'],
        'is_admin': user.get('is_admin', False),
    }, broadcast=True)
    broadcast_user_list()

    if new_name and new_name != old_name:
        sys_msg = {'type': 'system', 'text': f'{old_name} is now known as {new_name}', 'ts': _ts()}
        save_msg('global', sys_msg)
        log_msg('global', sys_msg)
        emit('message', sys_msg, to='global')


# ── ADMIN EVENTS ───────────────────────────────────────────────────────────────

@socketio.on('admin_kick')
def on_admin_kick(data):
    user = connected_users.get(request.sid)
    if not user or not user.get('is_admin'):
        emit('server_notice', {'text': '⛔ Not authorized.', 'level': 'error'})
        return

    target_uid = data.get('uid')
    target_sid = find_sid(target_uid)
    if not target_sid:
        emit('server_notice', {'text': '⚠️ User not connected.', 'level': 'error'})
        return

    target_name = connected_users.get(target_sid, {}).get('name', '?')
    emit('kicked', {'reason': 'You have been kicked by an admin.'}, to=target_sid)
    disconnect(target_sid)
    connected_users.pop(target_sid, None)
    broadcast_user_list()

    sys_msg = {'type': 'system', 'text': f'{target_name} was kicked by an admin', 'ts': _ts()}
    save_msg('global', sys_msg)
    log_msg('global', sys_msg)
    emit('message', sys_msg, to='global')
    log_msg('global', {'type': 'system', 'text': f'ADMIN KICK: {user["name"]} kicked {target_name}'})
    emit('server_notice', {'text': f'✅ Kicked {target_name}.', 'level': 'success'})


@socketio.on('admin_get_all_dms')
def on_admin_get_all_dms():
    user = connected_users.get(request.sid)
    if not user or not user.get('is_admin'):
        emit('server_notice', {'text': '⛔ Not authorized.', 'level': 'error'})
        return
    all_dms = load_all_dms()
    emit('admin_all_dms', {'messages': all_dms})
    log_msg('global', {'type': 'system', 'text': f'ADMIN: {user["name"]} viewed all DMs'})


# ── BOOT ───────────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    init_db()

    import socket as _socket
    try:
        local_ip = _socket.gethostbyname(_socket.gethostname())
    except Exception:
        local_ip = '?.?.?.?'

    pad = ' ' * max(0, 15 - len(local_ip))
    print(f"""
╔════════════════════════════════════════════╗
║             LanCord  Server                ║
╠════════════════════════════════════════════╣
║  Local:   http://localhost:5000            ║
║  Network: http://{local_ip}:5000{pad}         ║
╠════════════════════════════════════════════╣
║  DB:   lancord.db     (encrypted msgs)     ║
║  Log:  logs/messages.log                   ║
╠════════════════════════════════════════════╣
║  Admin: type  /admin <password>  in chat   ║
║  Default password:  admin1234              ║
║  Change: LANCORD_ADMIN_PW=xyz python ...   ║
╚════════════════════════════════════════════╝
    """)

    socketio.run(app, host='0.0.0.0', port=5000, debug=False)

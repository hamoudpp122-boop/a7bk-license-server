"""
A7BK License Server - Render Ready
"""

import sqlite3
import secrets
import string
import os
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# ========== Settings ==========
ADMIN_API_KEY = "A7BK_ADMIN_SECRET_KEY_2024"

# ========== Database Path (Render uses /tmp) ==========
DB_PATH = '/tmp/licenses.db'

print(f"📁 Database location: {DB_PATH}")

def init_db():
    """Initialize database and tables"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        
        c.execute('''CREATE TABLE IF NOT EXISTS licenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT UNIQUE NOT NULL,
            status TEXT DEFAULT 'active',
            hwid TEXT,
            hwid_locked BOOLEAN DEFAULT 0,
            expiry_date TEXT,
            last_seen TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            subscription_type TEXT DEFAULT 'unknown'
        )''')
        
        c.execute('''CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            license_key TEXT,
            action TEXT,
            ip TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP
        )''')
        
        conn.commit()
        conn.close()
        print("✅ Database ready")
        return True
    except Exception as e:
        print(f"❌ Database error: {e}")
        return False

def get_license(key):
    """Get license data"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT * FROM licenses WHERE license_key = ?", (key,))
        result = c.fetchone()
        conn.close()
        
        if result:
            return {
                'id': result[0],
                'license_key': result[1],
                'status': result[2],
                'hwid': result[3],
                'hwid_locked': result[4],
                'expiry_date': result[5],
                'last_seen': result[6],
                'created_at': result[7],
                'subscription_type': result[8]
            }
        return None
    except:
        return None

def update_license(key, **kwargs):
    """Update license data"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        for k, v in kwargs.items():
            c.execute(f"UPDATE licenses SET {k} = ? WHERE license_key = ?", (v, key))
        conn.commit()
        conn.close()
        return True
    except:
        return False

def add_license(license_key, sub_type, expiry_days):
    """Add new license"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        expiry = (datetime.now() + timedelta(days=expiry_days)).isoformat() if expiry_days else None
        c.execute("INSERT INTO licenses (license_key, subscription_type, expiry_date) VALUES (?, ?, ?)",
                  (license_key, sub_type, expiry))
        conn.commit()
        conn.close()
        return True
    except:
        return False

def log_action(key, action, ip):
    """Log activation event"""
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO logs (license_key, action, ip) VALUES (?, ?, ?)", (key, action, ip))
        conn.commit()
        conn.close()
    except:
        pass

def check_admin_auth():
    """Check admin API authentication"""
    auth_key = request.headers.get('X-Admin-Key')
    return auth_key and auth_key == ADMIN_API_KEY

# ========== User API ==========

@app.route('/api/activate', methods=['POST'])
def activate():
    """Activate license key"""
    data = request.json
    license_key = data.get('license_key', '').strip().upper()
    hwid = data.get('hwid')
    ip = request.remote_addr
    
    if not license_key or not hwid:
        return jsonify({'success': False, 'message': 'Missing data'}), 400
    
    lic = get_license(license_key)
    if not lic:
        log_action(license_key, 'invalid_key', ip)
        return jsonify({'success': False, 'message': 'Invalid license key'}), 401
    
    if lic['status'] == 'banned':
        log_action(license_key, 'banned_key', ip)
        return jsonify({'success': False, 'message': 'License key is banned'}), 403
    
    if lic['expiry_date']:
        expiry = datetime.fromisoformat(lic['expiry_date'])
        if datetime.now() > expiry:
            log_action(license_key, 'expired_key', ip)
            return jsonify({'success': False, 'message': 'License key expired'}), 403
    
    if lic['hwid_locked'] and lic['hwid'] and lic['hwid'] != hwid:
        log_action(license_key, 'hwid_mismatch', ip)
        return jsonify({'success': False, 'message': 'Key used on another device'}), 403
    
    update_license(license_key, hwid=hwid, hwid_locked=1, last_seen=datetime.now().isoformat())
    log_action(license_key, 'activate_success', ip)
    
    expiry_timestamp = None
    if lic['expiry_date']:
        expiry_timestamp = datetime.fromisoformat(lic['expiry_date']).timestamp()
    
    return jsonify({
        'success': True,
        'message': 'Activation successful',
        'expiry': expiry_timestamp,
        'expiry_date': lic['expiry_date'],
        'subscription_type': lic['subscription_type']
    })

@app.route('/api/verify', methods=['POST'])
def verify():
    """Periodic verification"""
    data = request.json
    license_key = data.get('license_key', '').strip().upper()
    hwid = data.get('hwid')
    ip = request.remote_addr
    
    lic = get_license(license_key)
    if not lic:
        return jsonify({'valid': False, 'action': 'block'}), 401
    
    update_license(license_key, last_seen=datetime.now().isoformat())
    
    if lic['status'] == 'banned':
        log_action(license_key, 'verify_banned', ip)
        return jsonify({'valid': False, 'action': 'block', 'message': 'License banned'}), 403
    
    if lic['hwid'] and lic['hwid'] != hwid:
        return jsonify({'valid': False, 'action': 'block', 'message': 'Unauthorized device'}), 403
    
    if lic['expiry_date']:
        expiry = datetime.fromisoformat(lic['expiry_date'])
        if datetime.now() > expiry:
            log_action(license_key, 'verify_expired', ip)
            return jsonify({'valid': False, 'action': 'block', 'message': 'License expired'}), 403
    
    expiry_timestamp = None
    if lic['expiry_date']:
        expiry_timestamp = datetime.fromisoformat(lic['expiry_date']).timestamp()
    
    log_action(license_key, 'verify_ok', ip)
    
    return jsonify({
        'valid': True,
        'action': 'continue',
        'expiry': expiry_timestamp,
        'expiry_date': lic['expiry_date']
    })

# ========== Admin API ==========

@app.route('/api/admin/licenses', methods=['GET'])
def admin_list():
    """List all licenses"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT license_key, status, hwid, expiry_date, last_seen, subscription_type FROM licenses ORDER BY created_at DESC")
    results = c.fetchall()
    conn.close()
    
    licenses = []
    for r in results:
        licenses.append({
            'key': r[0],
            'status': r[1],
            'hwid': r[2][:16] + '...' if r[2] else '-',
            'expiry': r[3][:10] if r[3] else 'Lifetime',
            'last_seen': r[4][:19] if r[4] else '-',
            'type': r[5]
        })
    
    return jsonify({'licenses': licenses})

@app.route('/api/admin/stats', methods=['GET'])
def admin_stats():
    """General statistics"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    c.execute("SELECT COUNT(*) FROM licenses")
    total = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM licenses WHERE status = 'active'")
    active = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM licenses WHERE status = 'banned'")
    banned = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM licenses WHERE hwid_locked = 1")
    used = c.fetchone()[0]
    
    conn.close()
    
    return jsonify({'total': total, 'active': active, 'banned': banned, 'used': used})

@app.route('/api/admin/create', methods=['POST'])
def admin_create():
    """Create new license key"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.json
    sub_type = data.get('type', 'monthly')
    
    types = {
        '24h': ('trial_24h', 1),
        '7d': ('trial_7d', 7),
        'monthly': ('monthly', 30),
        'yearly': ('yearly', 365),
        'lifetime': ('lifetime', None)
    }
    
    if sub_type not in types:
        return jsonify({'success': False, 'message': 'Invalid type'}), 400
    
    sub_name, days = types[sub_type]
    prefixes = {'24h': '24H', '7d': '7D', 'monthly': 'MTH', 'yearly': 'YER', 'lifetime': 'LIFE'}
    prefix = prefixes.get(sub_type, 'KEY')
    random_part = ''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    license_key = f"{prefix}-{random_part[:4]}-{random_part[4:8]}-{random_part[8:12]}-{random_part[12:16]}"
    
    add_license(license_key, sub_name, days)
    
    return jsonify({'success': True, 'license_key': license_key, 'type': sub_type, 'days': days if days else 'Lifetime'})

@app.route('/api/admin/set-status', methods=['POST'])
def admin_set_status():
    """Ban/Unban license key"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.json
    license_key = data.get('license_key')
    status = data.get('status')
    
    if not get_license(license_key):
        return jsonify({'success': False, 'message': 'Key not found'}), 404
    
    update_license(license_key, status=status)
    return jsonify({'success': True, 'message': f'Status changed to {status}'})

@app.route('/api/admin/delete', methods=['POST'])
def admin_delete():
    """Delete license key permanently"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.json
    license_key = data.get('license_key')
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DELETE FROM licenses WHERE license_key = ?", (license_key,))
    c.execute("DELETE FROM logs WHERE license_key = ?", (license_key,))
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Key deleted'})

@app.route('/api/admin/extend', methods=['POST'])
def admin_extend():
    """Extend license key duration"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.json
    license_key = data.get('license_key')
    days = data.get('days')
    lifetime = data.get('lifetime', False)
    
    lic = get_license(license_key)
    if not lic:
        return jsonify({'success': False, 'message': 'Key not found'}), 404
    
    if lifetime:
        update_license(license_key, expiry_date=None)
        return jsonify({'success': True, 'message': 'Converted to lifetime'})
    
    current = lic['expiry_date']
    if current:
        new_expiry = datetime.fromisoformat(current) + timedelta(days=days)
    else:
        new_expiry = datetime.now() + timedelta(days=days)
    
    update_license(license_key, expiry_date=new_expiry.isoformat())
    return jsonify({'success': True, 'message': f'Extended by {days} days'})

@app.route('/api/admin/details', methods=['POST'])
def admin_details():
    """Get license key details with logs"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.json
    license_key = data.get('license_key')
    
    lic = get_license(license_key)
    if not lic:
        return jsonify({'success': False, 'message': 'Key not found'}), 404
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT action, ip, timestamp FROM logs WHERE license_key = ? ORDER BY timestamp DESC LIMIT 20", (license_key,))
    logs = c.fetchall()
    conn.close()
    
    return jsonify({'success': True, 'license': lic, 'logs': [{'action': l[0], 'ip': l[1], 'time': l[2]} for l in logs]})

@app.route('/api/admin/search', methods=['POST'])
def admin_search():
    """Search for license key"""
    if not check_admin_auth():
        return jsonify({'error': 'Unauthorized'}), 401
    
    data = request.json
    search_term = data.get('search', '').strip().upper()
    
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT license_key, status, hwid, expiry_date, last_seen, subscription_type FROM licenses WHERE license_key LIKE ? ORDER BY created_at DESC", (f'%{search_term}%',))
    results = c.fetchall()
    conn.close()
    
    licenses = []
    for r in results:
        licenses.append({
            'key': r[0],
            'status': r[1],
            'hwid': r[2][:16] + '...' if r[2] else '-',
            'expiry': r[3][:10] if r[3] else 'Lifetime',
            'last_seen': r[4][:19] if r[4] else '-',
            'type': r[5]
        })
    
    return jsonify({'licenses': licenses})

@app.route('/')
def home():
    return jsonify({'status': 'A7BK License Server Running', 'version': '1.0'})

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
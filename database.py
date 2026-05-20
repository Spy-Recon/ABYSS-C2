import sqlite3
import json
from datetime import datetime

DB_PATH = 'cameras.db'

def _conn():
    c = sqlite3.connect(DB_PATH, timeout=20)
    c.execute('PRAGMA journal_mode=WAL')
    return c

def init_db():
    conn = _conn()
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS cameras (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL UNIQUE,
        port INTEGER DEFAULT 80,
        username TEXT,
        password TEXT,
        model TEXT,
        firmware TEXT,
        serial TEXT,
        hostname TEXT,
        status TEXT DEFAULT 'online',
        first_seen TEXT,
        last_seen TEXT,
        shell_type TEXT,
        os_info TEXT,
        country TEXT,
        isp TEXT,
        asn TEXT,
        notes TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS command_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        camera_id INTEGER,
        command TEXT,
        output TEXT,
        timestamp TEXT,
        FOREIGN KEY (camera_id) REFERENCES cameras (id)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS scan_results (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT,
        port INTEGER,
        vulnerable INTEGER DEFAULT 0,
        info TEXT,
        timestamp TEXT
    )''')
    # ---- NEW TABLES ----
    c.execute('''CREATE TABLE IF NOT EXISTS web_vulns (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT,
        ip TEXT,
        port INTEGER,
        vuln_type TEXT,
        cve TEXT,
        severity TEXT,
        evidence TEXT,
        exploitable INTEGER DEFAULT 0,
        timestamp TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS network_vulns (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT,
        port INTEGER,
        service TEXT,
        vuln_type TEXT,
        cve TEXT,
        severity TEXT,
        evidence TEXT,
        exploitable INTEGER DEFAULT 0,
        timestamp TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS shells (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT,
        port INTEGER,
        shell_type TEXT,
        listener_port INTEGER,
        protocol TEXT,
        status TEXT DEFAULT 'active',
        first_callback TEXT,
        last_seen TEXT,
        notes TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS dns_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT,
        parent TEXT,
        record_type TEXT,
        value TEXT,
        source TEXT,
        timestamp TEXT,
        UNIQUE(domain, record_type, value)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS cred_vault (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_ip TEXT,
        username TEXT,
        password TEXT,
        hash TEXT,
        service TEXT,
        port INTEGER,
        verified INTEGER DEFAULT 0,
        timestamp TEXT,
        UNIQUE(username, password, service)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS asn_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asn TEXT,
        org TEXT,
        country TEXT,
        prefix TEXT,
        ip_count INTEGER,
        imported INTEGER DEFAULT 0,
        timestamp TEXT,
        UNIQUE(asn, prefix)
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS web_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT UNIQUE,
        ip TEXT,
        port INTEGER,
        status_code INTEGER,
        server TEXT,
        title TEXT,
        cms TEXT,
        tech TEXT,
        country TEXT,
        asn TEXT,
        jarm TEXT,
        waf TEXT,
        screenshot TEXT,
        last_scanned TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS scan_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_type TEXT,
        target TEXT,
        params TEXT,
        started TEXT,
        completed TEXT,
        results_count INTEGER DEFAULT 0,
        status TEXT DEFAULT 'pending'
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS scan_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        module TEXT,
        target TEXT,
        action TEXT,
        result TEXT,
        success INTEGER DEFAULT 0,
        timestamp TEXT
    )''')
    c.execute('''CREATE INDEX IF NOT EXISTS idx_scan_log_module ON scan_log(module)''')
    c.execute('''CREATE INDEX IF NOT EXISTS idx_scan_log_target ON scan_log(target)''')
    c.execute('''CREATE INDEX IF NOT EXISTS idx_web_vulns_ip ON web_vulns(ip)''')
    c.execute('''CREATE INDEX IF NOT EXISTS idx_net_vulns_ip ON network_vulns(ip)''')
    c.execute('''CREATE INDEX IF NOT EXISTS idx_dns_parent ON dns_records(parent)''')
    c.execute('''CREATE INDEX IF NOT EXISTS idx_cred_service ON cred_vault(service)''')
    # Best-effort schema migration: add asn col if missing
    try:
        c.execute('ALTER TABLE cameras ADD COLUMN asn TEXT')
    except sqlite3.OperationalError:
        pass
    conn.commit()
    conn.close()

def add_camera(ip, port=80, username='', password='', model='', firmware='',
               serial='', hostname='', shell_type='', os_info='', country='', isp='', notes=''):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('''INSERT OR REPLACE INTO cameras 
        (ip, port, username, password, model, firmware, serial, hostname, shell_type, os_info, country, isp, notes, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT first_seen FROM cameras WHERE ip=?), ?), ?)''',
        (ip, port, username, password, model, firmware, serial, hostname, shell_type, os_info, country, isp, notes, ip, now, now))
    conn.commit()
    conn.close()

def update_camera_status(ip, status='online'):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('UPDATE cameras SET status=?, last_seen=? WHERE ip=?', (status, now, ip))
    conn.commit()
    conn.close()

def update_camera_info(ip, **kwargs):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    now = datetime.now().isoformat()
    sets = ', '.join(f'{k}=?' for k in kwargs)
    values = list(kwargs.values()) + [now, ip]
    c.execute(f'UPDATE cameras SET {sets}, last_seen=? WHERE ip=?', values)
    conn.commit()
    conn.close()

def log_command(camera_ip, command, output=''):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('SELECT id FROM cameras WHERE ip=?', (camera_ip,))
    row = c.fetchone()
    if row:
        c.execute('INSERT INTO command_log (camera_id, command, output, timestamp) VALUES (?, ?, ?, ?)',
                  (row[0], command, output, now))
    conn.commit()
    conn.close()

def get_all_cameras():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM cameras ORDER BY last_seen DESC')
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows

def get_camera(ip):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM cameras WHERE ip=?', (ip,))
    row = c.fetchone()
    conn.close()
    return dict(row) if row else None

def get_camera_count():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(*), SUM(CASE WHEN status="online" THEN 1 ELSE 0 END) FROM cameras')
    total, online = c.fetchone()
    conn.close()
    return total or 0, online or 0

def add_scan_result(ip, port, vulnerable, info=''):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('INSERT INTO scan_results (ip, port, vulnerable, info, timestamp) VALUES (?, ?, ?, ?, ?)',
              (ip, port, vulnerable, json.dumps(info) if isinstance(info, dict) else info, now))
    conn.commit()
    conn.close()

def get_stats():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('SELECT COUNT(DISTINCT ip) FROM scan_results')
    scanned = c.fetchone()[0] or 0
    c.execute('SELECT COUNT(DISTINCT ip) FROM scan_results WHERE vulnerable=1')
    vuln = c.fetchone()[0] or 0
    c.execute('SELECT COUNT(*) FROM cameras')
    owned = c.fetchone()[0] or 0
    c.execute('SELECT COUNT(*) FROM cameras WHERE status="online"')
    online = c.fetchone()[0] or 0
    try:
        c.execute('SELECT COUNT(*) FROM web_vulns')
        web_vulns = c.fetchone()[0] or 0
        c.execute('SELECT COUNT(*) FROM network_vulns')
        net_vulns = c.fetchone()[0] or 0
        c.execute('SELECT COUNT(*) FROM shells WHERE status="active"')
        shells_active = c.fetchone()[0] or 0
        c.execute('SELECT COUNT(*) FROM cred_vault')
        creds = c.fetchone()[0] or 0
    except sqlite3.OperationalError:
        web_vulns = net_vulns = shells_active = creds = 0
    conn.close()
    return {
        'scanned': scanned, 'vulnerable': vuln, 'owned': owned, 'online': online,
        'web_vulns': web_vulns, 'net_vulns': net_vulns,
        'shells': shells_active, 'creds': creds,
    }


# ---------------- WEB VULNS ----------------
def add_web_vuln(target, ip='', port=80, vuln_type='', cve='', severity='medium',
                 evidence='', exploitable=0):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('''INSERT INTO web_vulns (target, ip, port, vuln_type, cve, severity,
        evidence, exploitable, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (target, ip, port, vuln_type, cve, severity,
         json.dumps(evidence) if isinstance(evidence, (dict, list)) else str(evidence),
         int(bool(exploitable)), now))
    conn.commit()
    conn.close()

def get_web_vulns(limit=500):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM web_vulns ORDER BY id DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- NETWORK VULNS ----------------
def add_network_vuln(ip, port, service='', vuln_type='', cve='', severity='medium',
                     evidence='', exploitable=0):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('''INSERT INTO network_vulns (ip, port, service, vuln_type, cve, severity,
        evidence, exploitable, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (ip, port, service, vuln_type, cve, severity,
         json.dumps(evidence) if isinstance(evidence, (dict, list)) else str(evidence),
         int(bool(exploitable)), now))
    conn.commit()
    conn.close()

def get_network_vulns(limit=500):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM network_vulns ORDER BY id DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- SHELLS ----------------
def add_shell(ip, port, shell_type='reverse', listener_port=0, protocol='tcp', notes=''):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('''INSERT INTO shells (ip, port, shell_type, listener_port, protocol,
        first_callback, last_seen, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
        (ip, port, shell_type, listener_port, protocol, now, now, notes))
    rid = c.lastrowid
    conn.commit()
    conn.close()
    return rid

def update_shell_status(shell_id, status):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('UPDATE shells SET status=?, last_seen=? WHERE id=?', (status, now, shell_id))
    conn.commit()
    conn.close()

def get_shells():
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM shells ORDER BY last_seen DESC')
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- DNS ----------------
def add_dns_record(domain, record_type='A', value='', parent='', source=''):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    try:
        c.execute('''INSERT OR IGNORE INTO dns_records (domain, parent, record_type, value, source, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)''', (domain, parent, record_type, value, source, now))
        conn.commit()
    finally:
        conn.close()

def get_dns_records(parent=None, limit=2000):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    if parent:
        c.execute('SELECT * FROM dns_records WHERE parent=? ORDER BY id DESC LIMIT ?', (parent, limit))
    else:
        c.execute('SELECT * FROM dns_records ORDER BY id DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- CRED VAULT ----------------
def add_credential(username, password, service='', source_ip='', port=0, hash_val='', verified=0):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    try:
        c.execute('''INSERT OR IGNORE INTO cred_vault (source_ip, username, password, hash,
            service, port, verified, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            (source_ip, username, password, hash_val, service, port, int(bool(verified)), now))
        conn.commit()
    finally:
        conn.close()

def get_credentials(service=None, limit=5000):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    if service:
        c.execute('SELECT * FROM cred_vault WHERE service=? ORDER BY id DESC LIMIT ?', (service, limit))
    else:
        c.execute('SELECT * FROM cred_vault ORDER BY id DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows

def get_unique_cred_pairs(service=None, limit=2000):
    """Return unique (username, password) tuples for spraying"""
    conn = _conn()
    c = conn.cursor()
    if service:
        c.execute('SELECT DISTINCT username, password FROM cred_vault WHERE service=? LIMIT ?', (service, limit))
    else:
        c.execute('SELECT DISTINCT username, password FROM cred_vault LIMIT ?', (limit,))
    rows = c.fetchall()
    conn.close()
    return rows


# ---------------- ASN ----------------
def add_asn_target(asn, prefix, org='', country='', ip_count=0):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    try:
        c.execute('''INSERT OR IGNORE INTO asn_targets (asn, org, country, prefix, ip_count, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)''', (asn, org, country, prefix, ip_count, now))
        conn.commit()
    finally:
        conn.close()

def get_asn_targets(asn=None):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    if asn:
        c.execute('SELECT * FROM asn_targets WHERE asn=? ORDER BY id DESC', (asn,))
    else:
        c.execute('SELECT * FROM asn_targets ORDER BY id DESC')
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- WEB TARGETS ----------------
def upsert_web_target(url, **fields):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    fields['last_scanned'] = now
    cols = list(fields.keys())
    vals = [fields[k] if not isinstance(fields[k], (dict, list)) else json.dumps(fields[k]) for k in cols]
    placeholders = ', '.join('?' for _ in cols)
    set_clause = ', '.join(f'{k}=excluded.{k}' for k in cols)
    c.execute(f'''INSERT INTO web_targets (url, {", ".join(cols)})
        VALUES (?, {placeholders})
        ON CONFLICT(url) DO UPDATE SET {set_clause}''', [url] + vals)
    conn.commit()
    conn.close()

def get_web_targets(limit=2000):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM web_targets ORDER BY last_scanned DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- SCAN JOBS ----------------
def create_scan_job(scan_type, target, params=None):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('''INSERT INTO scan_jobs (scan_type, target, params, started, status)
        VALUES (?, ?, ?, ?, 'running')''',
        (scan_type, target, json.dumps(params) if params else '', now))
    rid = c.lastrowid
    conn.commit()
    conn.close()
    return rid

def complete_scan_job(job_id, results_count=0, status='completed'):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('UPDATE scan_jobs SET completed=?, results_count=?, status=? WHERE id=?',
              (now, results_count, status, job_id))
    conn.commit()
    conn.close()

def get_scan_jobs(limit=200):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute('SELECT * FROM scan_jobs ORDER BY id DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


# ---------------- SCAN LOG ----------------
def log_scan(module, target, action='', result='', success=0):
    conn = _conn()
    c = conn.cursor()
    now = datetime.now().isoformat()
    c.execute('''INSERT INTO scan_log (module, target, action, result, success, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)''',
        (module, target, action,
         json.dumps(result) if isinstance(result, (dict, list)) else str(result),
         int(bool(success)), now))
    conn.commit()
    conn.close()

def get_scan_log(module=None, target=None, limit=500):
    conn = _conn()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    if module and target:
        c.execute('SELECT * FROM scan_log WHERE module=? AND target=? ORDER BY id DESC LIMIT ?',
                  (module, target, limit))
    elif module:
        c.execute('SELECT * FROM scan_log WHERE module=? ORDER BY id DESC LIMIT ?', (module, limit))
    elif target:
        c.execute('SELECT * FROM scan_log WHERE target=? ORDER BY id DESC LIMIT ?', (target, limit))
    else:
        c.execute('SELECT * FROM scan_log ORDER BY id DESC LIMIT ?', (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows

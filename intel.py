"""
intel.py — Intelligence & notification module.

Features:
  - Telegram webhook notifications
  - Discord webhook notifications
  - AbuseIPDB IP reputation lookup
  - Camera screenshot grabbing (via HTTP snapshot URL)
  - Event dispatch (new shell, new vuln, scan complete, etc.)

Public API:
    send_telegram(message, chat_id=None, token=None) -> bool
    send_discord(message, webhook_url=None) -> bool
    check_abuseipdb(ip, api_key=None) -> dict
    grab_screenshot(ip, port=80, path='/snapshot.cgi') -> bytes | None
    notify(event_type, data, channels=None) -> dict
    get_config() -> dict
    set_config(**kwargs) -> dict
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime

from database import log_scan

try:
    import requests as _req
    HAS_REQUESTS = True
except Exception:
    HAS_REQUESTS = False

# =====================================================================
#  Config store (in-memory, settable via API)
# =====================================================================
_config = {
    'telegram_token': '',
    'telegram_chat_id': '',
    'discord_webhook': '',
    'abuseipdb_key': '',
    'notify_on': ['new_shell', 'critical_vuln', 'scan_complete'],
    'screenshot_paths': [
        '/snapshot.cgi', '/cgi-bin/snapshot.cgi', '/snap.jpg',
        '/image/jpeg.cgi', '/ISAPI/Streaming/channels/101/picture',
        '/onvif-http/snapshot', '/webcapture.jpg?command=snap&channel=1',
    ],
}
_config_lock = threading.Lock()


def get_config() -> dict:
    with _config_lock:
        safe = dict(_config)
        # Mask sensitive keys
        for k in ('telegram_token', 'discord_webhook', 'abuseipdb_key'):
            if safe.get(k):
                safe[k] = safe[k][:8] + '...' + safe[k][-4:]
        return safe


def set_config(**kwargs) -> dict:
    with _config_lock:
        for k, v in kwargs.items():
            if k in _config:
                _config[k] = v
    return get_config()


# =====================================================================
#  Telegram
# =====================================================================
def send_telegram(message: str, chat_id: str = None, token: str = None) -> bool:
    if not HAS_REQUESTS:
        return False
    tok = token or _config.get('telegram_token', '')
    cid = chat_id or _config.get('telegram_chat_id', '')
    if not tok or not cid:
        return False
    try:
        url = f'https://api.telegram.org/bot{tok}/sendMessage'
        r = _req.post(url, json={
            'chat_id': cid,
            'text': message,
            'parse_mode': 'HTML',
            'disable_web_page_preview': True,
        }, timeout=10)
        return r.status_code == 200
    except Exception:
        return False


# =====================================================================
#  Discord
# =====================================================================
def send_discord(message: str, webhook_url: str = None) -> bool:
    if not HAS_REQUESTS:
        return False
    url = webhook_url or _config.get('discord_webhook', '')
    if not url:
        return False
    try:
        r = _req.post(url, json={'content': message}, timeout=10)
        return r.status_code in (200, 204)
    except Exception:
        return False


# =====================================================================
#  AbuseIPDB
# =====================================================================
def check_abuseipdb(ip: str, api_key: str = None) -> dict:
    if not HAS_REQUESTS:
        return {'error': 'requests not available'}
    key = api_key or _config.get('abuseipdb_key', '')
    if not key:
        return {'error': 'no API key configured'}
    try:
        r = _req.get('https://api.abuseipdb.com/api/v2/check',
                     headers={'Key': key, 'Accept': 'application/json'},
                     params={'ipAddress': ip, 'maxAgeInDays': '90'},
                     timeout=10)
        if r.status_code == 200:
            data = r.json().get('data', {})
            log_scan('intel', ip, 'abuseipdb',
                     f"score={data.get('abuseConfidenceScore')}", 1)
            return data
        return {'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'error': str(e)}


# =====================================================================
#  Screenshot grabbing
# =====================================================================
def grab_screenshot(ip: str, port: int = 80, path: str = None,
                    username: str = '', password: str = '',
                    timeout: int = 8) -> bytes | None:
    if not HAS_REQUESTS:
        return None
    paths = [path] if path else _config.get('screenshot_paths', ['/snapshot.cgi'])
    proto = 'https' if port in (443, 8443) else 'http'
    auth = (username, password) if username else None

    for p in paths:
        url = f'{proto}://{ip}:{port}{p}'
        try:
            r = _req.get(url, auth=auth, timeout=timeout, verify=False,
                        stream=True)
            if r.status_code == 200:
                ct = r.headers.get('Content-Type', '')
                if 'image' in ct or len(r.content) > 5000:
                    log_scan('intel', ip, 'screenshot',
                             f'{url} {len(r.content)}B', 1)
                    return r.content
        except Exception:
            continue
    return None


# =====================================================================
#  Unified notification dispatcher
# =====================================================================
def notify(event_type: str, data: dict, channels: list[str] = None) -> dict:
    """
    Send notification about an event. Channels: ['telegram', 'discord'].
    If channels=None, uses config notify_on rules.
    """
    if not channels:
        if event_type not in _config.get('notify_on', []):
            return {'sent': False, 'reason': 'event not in notify_on'}
        channels = []
        if _config.get('telegram_token'):
            channels.append('telegram')
        if _config.get('discord_webhook'):
            channels.append('discord')

    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    msg = f"<b>[{event_type.upper()}]</b> {ts}\n"
    for k, v in data.items():
        msg += f"  <b>{k}:</b> {v}\n"

    results = {}
    if 'telegram' in channels:
        results['telegram'] = send_telegram(msg)
    if 'discord' in channels:
        # Discord doesn't parse HTML, strip tags
        plain = msg.replace('<b>', '**').replace('</b>', '**')
        results['discord'] = send_discord(plain)

    return {'sent': True, 'channels': results}


if __name__ == '__main__':
    import sys
    if len(sys.argv) < 2:
        print('usage: intel.py abuseipdb <ip> [key]')
        print('       intel.py screenshot <ip> [port]')
        print('       intel.py telegram <message> [token] [chat_id]')
        print('       intel.py discord <message> [webhook_url]')
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == 'abuseipdb':
        ip = sys.argv[2]
        key = sys.argv[3] if len(sys.argv) > 3 else None
        print(json.dumps(check_abuseipdb(ip, key), indent=2))
    elif cmd == 'screenshot':
        ip = sys.argv[2]
        port = int(sys.argv[3]) if len(sys.argv) > 3 else 80
        img = grab_screenshot(ip, port)
        if img:
            fname = f'screenshot_{ip.replace(".", "_")}.jpg'
            open(fname, 'wb').write(img)
            print(f'Saved {fname} ({len(img)} bytes)')
        else:
            print('No screenshot captured')
    elif cmd == 'telegram':
        print(send_telegram(sys.argv[2],
                            sys.argv[4] if len(sys.argv) > 4 else None,
                            sys.argv[3] if len(sys.argv) > 3 else None))
    elif cmd == 'discord':
        print(send_discord(sys.argv[2],
                           sys.argv[3] if len(sys.argv) > 3 else None))

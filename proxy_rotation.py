"""
Proxy rotation: Tor (SOCKS5 127.0.0.1:9050) + custom SOCKS5/HTTP proxy lists.
Use new_tor_circuit() to force a new exit node via the Tor control port.
"""
import random
import threading
import time
import socket


# ---------------- DEFAULT POOL ----------------
DEFAULT_TOR = {
    'http': 'socks5h://127.0.0.1:9050',
    'https': 'socks5h://127.0.0.1:9050',
}

# Add your private SOCKS5/HTTP proxies here (host:port[:user:pass])
CUSTOM_PROXIES = []


class ProxyPool:
    """Thread-safe rotating proxy pool"""
    def __init__(self, proxies=None, mode='roundrobin'):
        self.proxies = list(proxies or [])
        self.mode = mode
        self._idx = 0
        self._lock = threading.Lock()
        self._dead = set()

    def add(self, proxy):
        with self._lock:
            if proxy not in self.proxies:
                self.proxies.append(proxy)

    def remove(self, proxy):
        with self._lock:
            if proxy in self.proxies:
                self.proxies.remove(proxy)
            self._dead.discard(proxy)

    def mark_dead(self, proxy):
        with self._lock:
            self._dead.add(proxy)

    def get(self):
        with self._lock:
            alive = [p for p in self.proxies if p not in self._dead]
            if not alive:
                # Reset dead set if everything is dead
                self._dead.clear()
                alive = list(self.proxies)
            if not alive:
                return None
            if self.mode == 'random':
                return random.choice(alive)
            self._idx = (self._idx + 1) % len(alive)
            return alive[self._idx]

    def size(self):
        with self._lock:
            return len(self.proxies) - len(self._dead)


def parse_proxy(spec):
    """
    Parse a proxy spec string into a `requests` proxies dict.
    Supports:
      socks5://host:port
      socks5h://host:port
      http://host:port
      host:port            (defaults to socks5h)
      host:port:user:pass  (defaults to socks5h with auth)
    """
    if isinstance(spec, dict):
        return spec
    if not spec:
        return None
    s = spec.strip()
    if '://' not in s:
        parts = s.split(':')
        if len(parts) == 2:
            host, port = parts
            url = f'socks5h://{host}:{port}'
        elif len(parts) == 4:
            host, port, user, pwd = parts
            url = f'socks5h://{user}:{pwd}@{host}:{port}'
        else:
            url = f'socks5h://{s}'
    else:
        url = s
    return {'http': url, 'https': url}


def tor_proxies():
    return DEFAULT_TOR.copy()


def check_tor(timeout=8):
    """Verify Tor is up and we're using an exit by hitting check.torproject.org"""
    import requests
    try:
        r = requests.get('https://check.torproject.org/api/ip',
                         proxies=DEFAULT_TOR, timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        return None
    return None


def new_tor_circuit(control_port=9051, password='', timeout=5):
    """Force Tor to build a new circuit via the control port (NEWNYM signal)"""
    try:
        s = socket.create_connection(('127.0.0.1', control_port), timeout=timeout)
        if password:
            s.sendall(f'AUTHENTICATE "{password}"\r\n'.encode())
        else:
            s.sendall(b'AUTHENTICATE\r\n')
        if b'250' not in s.recv(256):
            s.close()
            return False
        s.sendall(b'SIGNAL NEWNYM\r\n')
        ok = b'250' in s.recv(128)
        s.sendall(b'QUIT\r\n')
        s.close()
        return ok
    except Exception:
        return False


def load_proxy_list(path):
    """Load a newline-separated proxy list from a file"""
    proxies = []
    try:
        with open(path, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    proxies.append(line)
    except Exception:
        pass
    return proxies


# Global rotating pool
GLOBAL_POOL = ProxyPool(CUSTOM_PROXIES, mode='random')


def get_proxies(use_tor=False):
    """Return a `requests`-compatible proxies dict, or None"""
    if use_tor:
        return tor_proxies()
    spec = GLOBAL_POOL.get()
    if not spec:
        return None
    return parse_proxy(spec)


if __name__ == '__main__':
    info = check_tor()
    if info:
        print(f'[+] Tor is up, exit IP: {info.get("IP")}')
    else:
        print('[-] Tor not reachable on 127.0.0.1:9050')
    print(f'[*] Custom pool size: {GLOBAL_POOL.size()}')

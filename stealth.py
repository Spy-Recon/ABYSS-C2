"""
Stealth utilities: User-Agent rotation, header randomization, rate limiting.
Shared by all scanner/exploit modules.
"""
import random
import time
import threading
from collections import defaultdict


# ---------------- USER AGENTS ----------------
USER_AGENTS = [
    # Real browsers (Chrome / Firefox / Safari / Edge)
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) Gecko/20100101 Firefox/122.0',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0',
    # Mobile
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1',
    'Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36',
    # Bots/scanners (occasionally useful — looks legit to many WAFs)
    'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
]

ACCEPT_LANGUAGES = [
    'en-US,en;q=0.9', 'en-GB,en;q=0.8', 'en-US,en;q=0.5',
    'it-IT,it;q=0.9,en;q=0.8', 'fr-FR,fr;q=0.9,en;q=0.8',
    'de-DE,de;q=0.9,en;q=0.8', 'es-ES,es;q=0.9,en;q=0.8',
    'zh-CN,zh;q=0.9,en;q=0.8',
]

ACCEPT_ENCODINGS = ['gzip, deflate, br', 'gzip, deflate', 'identity']


def random_user_agent():
    return random.choice(USER_AGENTS)


def random_headers(extra=None, referer=None):
    """Return a fresh randomized header dict for HTTP requests"""
    h = {
        'User-Agent': random_user_agent(),
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
        'Accept-Language': random.choice(ACCEPT_LANGUAGES),
        'Accept-Encoding': random.choice(ACCEPT_ENCODINGS),
        'Connection': random.choice(['keep-alive', 'close']),
        'Cache-Control': random.choice(['no-cache', 'max-age=0']),
        'Upgrade-Insecure-Requests': '1',
    }
    if referer:
        h['Referer'] = referer
    if random.random() < 0.3:
        h['DNT'] = '1'
    if random.random() < 0.4:
        h['Sec-Fetch-Site'] = random.choice(['none', 'same-origin', 'cross-site'])
        h['Sec-Fetch-Mode'] = random.choice(['navigate', 'cors'])
        h['Sec-Fetch-Dest'] = 'document'
    if extra:
        h.update(extra)
    return h


# ---------------- RATE LIMITER ----------------
class RateLimiter:
    """
    Per-/24 (or any prefix) rate limiter.
    Default: max 8 req/sec per /24, with jitter.
    """
    def __init__(self, per_subnet_limit=8, window=1.0, jitter=(0.05, 0.25)):
        self.per_subnet_limit = per_subnet_limit
        self.window = window
        self.jitter = jitter
        self._buckets = defaultdict(list)
        self._lock = threading.Lock()

    def _subnet24(self, ip):
        try:
            return '.'.join(ip.split('.')[:3]) + '.0/24'
        except Exception:
            return ip

    def acquire(self, ip):
        """Block until it's safe to send a request to this IP. Adds light jitter."""
        key = self._subnet24(ip)
        while True:
            now = time.time()
            with self._lock:
                bucket = self._buckets[key]
                bucket[:] = [t for t in bucket if now - t < self.window]
                if len(bucket) < self.per_subnet_limit:
                    bucket.append(now)
                    break
                wait = self.window - (now - bucket[0]) + 0.01
            time.sleep(max(wait, 0.05))
        # Random jitter to break patterns
        time.sleep(random.uniform(*self.jitter))


# Global default rate limiter — modules can import and share
GLOBAL_RATE_LIMITER = RateLimiter(per_subnet_limit=10, window=1.0, jitter=(0.0, 0.1))


# ---------------- STEALTH SESSION ----------------
def stealth_session(proxies=None, timeout=10, verify=False):
    """Return a requests.Session with random UA + sane defaults"""
    import requests
    s = requests.Session()
    s.headers.update(random_headers())
    if proxies:
        s.proxies = proxies
    s.verify = verify
    return s


def stealth_get(url, *, session=None, rate_limit=True, ip_for_rate=None,
                proxies=None, timeout=10, verify=False, **kwargs):
    import requests
    if rate_limit and ip_for_rate:
        GLOBAL_RATE_LIMITER.acquire(ip_for_rate)
    headers = kwargs.pop('headers', None) or random_headers()
    if session:
        return session.get(url, headers=headers, timeout=timeout, verify=verify,
                           proxies=proxies, **kwargs)
    return requests.get(url, headers=headers, timeout=timeout, verify=verify,
                        proxies=proxies, **kwargs)


def stealth_post(url, *, session=None, rate_limit=True, ip_for_rate=None,
                 proxies=None, timeout=10, verify=False, **kwargs):
    import requests
    if rate_limit and ip_for_rate:
        GLOBAL_RATE_LIMITER.acquire(ip_for_rate)
    headers = kwargs.pop('headers', None) or random_headers()
    if session:
        return session.post(url, headers=headers, timeout=timeout, verify=verify,
                            proxies=proxies, **kwargs)
    return requests.post(url, headers=headers, timeout=timeout, verify=verify,
                         proxies=proxies, **kwargs)

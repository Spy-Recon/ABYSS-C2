"""
GeoIP & ISP/ASN lookup for an IP using free sources:
  - ip-api.com (free, 45 req/min, no auth)
  - ipinfo.io (free, no auth, ratelimited ~50k/mo)
  - bgpview.io as fallback
Caches results in-memory to avoid hammering.
"""
import threading
import time
from stealth import stealth_get
from database import log_scan


_CACHE = {}
_CACHE_LOCK = threading.Lock()
_CACHE_TTL = 6 * 3600   # 6h
_LAST_CALL = {'ip-api': 0.0}
_RATE_LOCK = threading.Lock()


def _cached(ip):
    with _CACHE_LOCK:
        entry = _CACHE.get(ip)
        if entry and time.time() - entry['ts'] < _CACHE_TTL:
            return entry['data']
    return None


def _store(ip, data):
    with _CACHE_LOCK:
        _CACHE[ip] = {'ts': time.time(), 'data': data}


def _ratelimit(provider, min_interval=1.4):
    with _RATE_LOCK:
        last = _LAST_CALL.get(provider, 0.0)
        wait = (last + min_interval) - time.time()
        if wait > 0:
            time.sleep(wait)
        _LAST_CALL[provider] = time.time()


# ---------------- ip-api.com ----------------
def _from_ipapi(ip):
    _ratelimit('ip-api', 1.4)
    url = (f'http://ip-api.com/json/{ip}'
           '?fields=status,country,countryCode,region,regionName,city,zip,lat,lon,'
           'timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query')
    try:
        r = stealth_get(url, timeout=8, rate_limit=False)
        if r.status_code == 200:
            d = r.json()
            if d.get('status') == 'success':
                return {
                    'ip': d.get('query', ip),
                    'country': d.get('country', ''),
                    'country_code': d.get('countryCode', ''),
                    'region': d.get('regionName', ''),
                    'city': d.get('city', ''),
                    'zip': d.get('zip', ''),
                    'lat': d.get('lat'), 'lon': d.get('lon'),
                    'timezone': d.get('timezone', ''),
                    'isp': d.get('isp', ''),
                    'org': d.get('org', ''),
                    'asn': d.get('as', ''),
                    'as_name': d.get('asname', ''),
                    'hostname': d.get('reverse', ''),
                    'mobile': bool(d.get('mobile')),
                    'proxy': bool(d.get('proxy')),
                    'hosting': bool(d.get('hosting')),
                    'source': 'ip-api',
                }
    except Exception as e:
        log_scan('recon_geoip', ip, 'ip-api', f'error: {e}', 0)
    return None


# ---------------- ipinfo.io ----------------
def _from_ipinfo(ip):
    try:
        r = stealth_get(f'https://ipinfo.io/{ip}/json', timeout=8, rate_limit=False)
        if r.status_code == 200:
            d = r.json()
            loc = d.get('loc', ',').split(',')
            return {
                'ip': d.get('ip', ip),
                'country_code': d.get('country', ''),
                'country': d.get('country', ''),
                'region': d.get('region', ''),
                'city': d.get('city', ''),
                'zip': d.get('postal', ''),
                'lat': float(loc[0]) if loc[0] else None,
                'lon': float(loc[1]) if len(loc) > 1 and loc[1] else None,
                'timezone': d.get('timezone', ''),
                'isp': d.get('org', ''),
                'org': d.get('org', ''),
                'asn': d.get('org', '').split(' ')[0] if d.get('org', '').startswith('AS') else '',
                'hostname': d.get('hostname', ''),
                'source': 'ipinfo',
            }
    except Exception as e:
        log_scan('recon_geoip', ip, 'ipinfo', f'error: {e}', 0)
    return None


# ---------------- Public API ----------------
def geoip(ip):
    """Lookup geolocation + ISP + ASN for an IP. Cached."""
    cached = _cached(ip)
    if cached:
        return cached
    data = _from_ipapi(ip) or _from_ipinfo(ip)
    if data:
        _store(ip, data)
        log_scan('recon_geoip', ip, 'lookup',
                 f'{data.get("country_code", "")}/{data.get("isp", "")}', 1)
    return data or {}


def bulk_geoip(ips, max_concurrent=4):
    """Lookup many IPs (sequential due to ip-api ratelimit)."""
    out = {}
    for ip in ips:
        out[ip] = geoip(ip)
    return out


if __name__ == '__main__':
    import sys, json as _json
    ip = sys.argv[1] if len(sys.argv) > 1 else '1.1.1.1'
    print(_json.dumps(geoip(ip), indent=2))

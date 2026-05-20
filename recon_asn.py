"""
ASN reconnaissance: query BGP info, CIDR prefixes, expand ASN -> IPs.
Sources (free, no auth): RIPEstat, Team Cymru WHOIS, BGPView.
"""
import socket
import ipaddress
import re

from stealth import stealth_get, random_headers
from database import add_asn_target, log_scan


# ---------------- BGPView (free, no auth) ----------------
def asn_info(asn):
    """Return ASN org/country/prefixes via BGPView free API"""
    asn_num = str(asn).upper().lstrip('AS')
    out = {'asn': f'AS{asn_num}', 'org': '', 'country': '', 'prefixes': []}
    try:
        r = stealth_get(f'https://api.bgpview.io/asn/{asn_num}', timeout=12, rate_limit=False)
        if r.status_code == 200:
            data = r.json().get('data', {}) or {}
            out['org'] = data.get('name', '') or data.get('description_short', '')
            out['country'] = data.get('country_code', '')
    except Exception as e:
        log_scan('recon_asn', f'AS{asn_num}', 'asn_info', f'error: {e}', 0)
    try:
        r = stealth_get(f'https://api.bgpview.io/asn/{asn_num}/prefixes',
                        timeout=15, rate_limit=False)
        if r.status_code == 200:
            data = r.json().get('data', {}) or {}
            for p in data.get('ipv4_prefixes', []) or []:
                pfx = p.get('prefix')
                if pfx:
                    out['prefixes'].append(pfx)
    except Exception as e:
        log_scan('recon_asn', f'AS{asn_num}', 'prefixes', f'error: {e}', 0)
    return out


def asn_for_ip(ip):
    """Lookup which ASN owns an IP via Team Cymru DNS WHOIS"""
    try:
        rev = '.'.join(reversed(ip.split('.'))) + '.origin.asn.cymru.com'
        ans = socket.gethostbyname_ex(rev)
        # Cymru returns TXT records; gethostbyname_ex won't fetch them — fall back to bgpview
    except Exception:
        pass
    try:
        r = stealth_get(f'https://api.bgpview.io/ip/{ip}', timeout=10, rate_limit=False)
        if r.status_code == 200:
            data = r.json().get('data', {}) or {}
            asns = data.get('prefixes', [{}])[0].get('asn', {}) if data.get('prefixes') else {}
            return {
                'ip': ip,
                'asn': f'AS{asns.get("asn", "")}' if asns.get('asn') else '',
                'org': asns.get('name', ''),
                'country': asns.get('country_code', ''),
                'prefix': data.get('prefixes', [{}])[0].get('prefix', '') if data.get('prefixes') else '',
            }
    except Exception as e:
        log_scan('recon_asn', ip, 'asn_for_ip', f'error: {e}', 0)
    return None


# ---------------- RIPEstat (fallback) ----------------
def ripe_announced_prefixes(asn):
    """Fallback: RIPEstat announced-prefixes (free, no auth)"""
    asn_num = str(asn).upper().lstrip('AS')
    prefixes = []
    try:
        r = stealth_get(
            f'https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn_num}',
            timeout=15, rate_limit=False)
        if r.status_code == 200:
            for p in r.json().get('data', {}).get('prefixes', []):
                pfx = p.get('prefix')
                if pfx and ':' not in pfx:  # ipv4 only
                    prefixes.append(pfx)
    except Exception as e:
        log_scan('recon_asn', f'AS{asn_num}', 'ripe_prefixes', f'error: {e}', 0)
    return prefixes


# ---------------- Expand ASN -> IPs ----------------
def expand_prefix(prefix, max_ips=4096):
    """Expand a CIDR to a list of IPs (capped)"""
    out = []
    try:
        net = ipaddress.ip_network(prefix, strict=False)
        if net.num_addresses > max_ips:
            # Sample evenly
            step = net.num_addresses // max_ips
            for i, ip in enumerate(net.hosts()):
                if i % max(step, 1) == 0:
                    out.append(str(ip))
                if len(out) >= max_ips:
                    break
        else:
            out = [str(ip) for ip in net.hosts()]
    except Exception:
        pass
    return out


def import_asn(asn, save=True, max_prefixes=64):
    """High-level: fetch ASN -> save prefixes to DB and return summary"""
    info = asn_info(asn)
    if not info.get('prefixes'):
        info['prefixes'] = ripe_announced_prefixes(asn)
    saved = 0
    for pfx in info['prefixes'][:max_prefixes]:
        try:
            net = ipaddress.ip_network(pfx, strict=False)
            ip_count = net.num_addresses
        except Exception:
            ip_count = 0
        if save:
            add_asn_target(info['asn'], pfx, info['org'], info['country'], ip_count)
            saved += 1
    log_scan('recon_asn', info['asn'], 'import',
             f'org={info["org"]} prefixes={len(info["prefixes"])} saved={saved}', 1)
    return {
        'asn': info['asn'], 'org': info['org'], 'country': info['country'],
        'prefix_count': len(info['prefixes']), 'saved': saved,
        'prefixes': info['prefixes'][:max_prefixes],
    }


def search_asn_by_org(query, limit=20):
    """Search ASNs by org name via BGPView"""
    results = []
    try:
        r = stealth_get(f'https://api.bgpview.io/search?query_term={query}',
                        timeout=15, rate_limit=False)
        if r.status_code == 200:
            for asn in r.json().get('data', {}).get('asns', [])[:limit]:
                results.append({
                    'asn': f'AS{asn.get("asn", "")}',
                    'name': asn.get('name', ''),
                    'description': asn.get('description', ''),
                    'country': asn.get('country_code', ''),
                })
    except Exception as e:
        log_scan('recon_asn', query, 'search', f'error: {e}', 0)
    return results


if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1:
        print(import_asn(sys.argv[1]))
    else:
        print('usage: python recon_asn.py AS<num>|<num>')

"""
DNS reconnaissance:
  - Subdomain enumeration via crt.sh + wordlist brute (gevent-style threading)
  - Record fetch (A, AAAA, MX, NS, TXT, CNAME, SOA)
  - Zone transfer attempt (AXFR)
  - Reverse DNS (PTR)
Uses dnspython if available, falls back to socket + stealth_get for crt.sh.
"""
import socket
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from stealth import stealth_get
from database import add_dns_record, log_scan

try:
    import dns.resolver
    import dns.zone
    import dns.query
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


COMMON_SUBDOMAINS = [
    'www', 'mail', 'ftp', 'webmail', 'smtp', 'pop', 'imap', 'admin', 'portal',
    'vpn', 'ns1', 'ns2', 'mx', 'mx1', 'mx2', 'remote', 'blog', 'shop', 'api',
    'dev', 'staging', 'test', 'beta', 'qa', 'uat', 'prod', 'demo', 'app',
    'mobile', 'm', 'cpanel', 'whm', 'webdisk', 'autodiscover', 'autoconfig',
    'cdn', 'static', 'assets', 'img', 'images', 'media', 'video', 'download',
    'docs', 'wiki', 'support', 'help', 'kb', 'forum', 'community', 'jira',
    'confluence', 'gitlab', 'git', 'jenkins', 'ci', 'build', 'deploy',
    'monitoring', 'grafana', 'kibana', 'elastic', 'es', 'prometheus',
    'mysql', 'mssql', 'db', 'database', 'mongo', 'redis', 'rabbit', 'kafka',
    'auth', 'login', 'sso', 'identity', 'okta', 'ldap', 'ad',
    'ssh', 'rdp', 'terminal', 'shell', 'jump', 'bastion',
    'panel', 'dashboard', 'control', 'manage', 'admin1', 'administrator',
    'old', 'new', 'backup', 'archive', 'legacy', 'temp', 'tmp',
    'internal', 'intranet', 'corp', 'office', 'hr', 'finance',
    'webapp', 'app1', 'app2', 'srv', 'srv1', 'srv2', 'host', 'host1',
    'firewall', 'fw', 'gateway', 'gw', 'router', 'switch',
    'voip', 'sip', 'pbx', 'call',
    'webconf', 'meet', 'video', 'zoom',
    'cloud', 'aws', 'azure', 'gcp', 's3', 'storage', 'files', 'share',
    'public', 'private', 'secure', 'ssl', 'tls',
    'cms', 'wp', 'wordpress', 'drupal', 'joomla', 'magento',
    'crm', 'erp', 'sap', 'salesforce',
]


# ---------------- crt.sh subdomain enum ----------------
def crtsh_subdomains(domain, limit=2000):
    """Pull subdomains from Certificate Transparency logs via crt.sh"""
    found = set()
    try:
        url = f'https://crt.sh/?q=%25.{domain}&output=json'
        r = stealth_get(url, timeout=20, rate_limit=False)
        if r.status_code == 200:
            try:
                data = r.json()
            except Exception:
                # crt.sh sometimes returns malformed JSON; salvage with regex
                data = []
                for m in re.finditer(r'"name_value":"([^"]+)"', r.text):
                    data.append({'name_value': m.group(1)})
            for entry in data[:limit * 4]:
                names = entry.get('name_value', '').split('\n')
                for n in names:
                    n = n.strip().lower().lstrip('*.')
                    if n.endswith(domain) and ' ' not in n:
                        found.add(n)
                if len(found) >= limit:
                    break
    except Exception as e:
        log_scan('recon_dns', domain, 'crtsh', f'error: {e}', 0)
    return sorted(found)


# ---------------- DNS record fetch ----------------
def resolve(domain, rtype='A'):
    """Resolve a single record type. Returns list of strings."""
    out = []
    if HAS_DNSPYTHON:
        try:
            r = dns.resolver.Resolver()
            r.timeout = 4
            r.lifetime = 6
            ans = r.resolve(domain, rtype)
            out = [str(a).rstrip('.') for a in ans]
        except Exception:
            pass
    else:
        if rtype == 'A':
            try:
                out = [socket.gethostbyname(domain)]
            except Exception:
                pass
    return out


def all_records(domain):
    """Get A, AAAA, MX, NS, TXT, CNAME, SOA for domain"""
    rec = {}
    for rt in ('A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA'):
        vals = resolve(domain, rt)
        if vals:
            rec[rt] = vals
            for v in vals:
                add_dns_record(domain, rt, v, parent=domain, source='dns')
    return rec


# ---------------- AXFR (zone transfer) ----------------
def try_axfr(domain):
    """Attempt zone transfer from each NS — returns (ns, list_of_names) on success."""
    if not HAS_DNSPYTHON:
        return []
    out = []
    nss = resolve(domain, 'NS')
    for ns in nss:
        try:
            z = dns.zone.from_xfr(dns.query.xfr(ns, domain, timeout=8))
            names = [str(n) + '.' + domain for n in z.nodes.keys() if str(n) != '@']
            out.append({'ns': ns, 'names': names, 'count': len(names)})
            log_scan('recon_dns', domain, 'axfr', f'SUCCESS via {ns} ({len(names)} names)', 1)
            for nm in names:
                add_dns_record(nm.rstrip('.'), 'AXFR', ns, parent=domain, source='axfr')
        except Exception:
            continue
    return out


# ---------------- Subdomain brute ----------------
def _brute_one(sub, domain):
    fqdn = f'{sub}.{domain}'
    ips = resolve(fqdn, 'A')
    if ips:
        for ip in ips:
            add_dns_record(fqdn, 'A', ip, parent=domain, source='brute')
        return (fqdn, ips)
    return None


def brute_subdomains(domain, wordlist=None, threads=50):
    """Wordlist subdomain brute. Returns list of (fqdn, [ips])."""
    wl = wordlist or COMMON_SUBDOMAINS
    found = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futs = {pool.submit(_brute_one, s, domain): s for s in wl}
        for fut in as_completed(futs):
            try:
                r = fut.result()
                if r:
                    found.append(r)
            except Exception:
                continue
    log_scan('recon_dns', domain, 'brute', f'{len(found)} subs found', 1 if found else 0)
    return found


# ---------------- PTR (reverse DNS) ----------------
def reverse_dns(ip):
    try:
        h = socket.gethostbyaddr(ip)
        return h[0]
    except Exception:
        return None


# ---------------- High-level orchestrator ----------------
def full_recon(domain, do_brute=True, do_axfr=True, threads=50):
    """Run full DNS recon on a domain"""
    result = {'domain': domain, 'records': {}, 'subdomains': [], 'axfr': [], 'ct_subs': []}
    result['records'] = all_records(domain)
    result['ct_subs'] = crtsh_subdomains(domain)
    for sub in result['ct_subs']:
        ips = resolve(sub, 'A')
        for ip in ips:
            add_dns_record(sub, 'A', ip, parent=domain, source='crtsh')
    if do_brute:
        result['subdomains'] = brute_subdomains(domain, threads=threads)
    if do_axfr:
        result['axfr'] = try_axfr(domain)
    log_scan('recon_dns', domain, 'full',
             f'ct={len(result["ct_subs"])} brute={len(result["subdomains"])} axfr={len(result["axfr"])}', 1)
    return result


if __name__ == '__main__':
    import sys, json as _json
    if len(sys.argv) > 1:
        print(_json.dumps(full_recon(sys.argv[1]), indent=2))
    else:
        print('usage: python recon_dns.py <domain>')

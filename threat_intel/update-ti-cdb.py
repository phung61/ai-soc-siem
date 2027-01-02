#!/usr/bin/env python3
import csv, hashlib, ipaddress, json, os, pwd, grp, subprocess, urllib.request
from urllib.parse import urlparse

LIST_DIR = '/var/ossec/etc/lists'
LAB_IOC  = '/etc/ti-lab-ioc.csv'
OTX_KEY  = open('/etc/ti-otx.key').read().strip() if os.path.exists('/etc/ti-otx.key') else ''

def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {'User-Agent': 'wazuh-ti'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode('utf-8', 'replace')

def is_ip(v):
    try: ipaddress.ip_address(v); return True
    except ValueError: return False

def clean(v):
    return ''.join(c if c.isalnum() or c in '-_.' else '_' for c in v)[:60] or 'feed'

ip, dom, md5 = {}, {}, {}

try:
    for l in get('https://feodotracker.abuse.ch/downloads/ipblocklist.txt').splitlines():
        l = l.strip()
        if is_ip(l): ip[l] = 'feodo-c2'
    print('Feodo: OK')
except Exception as e:
    print('Feodo loi (bo qua):', e)

try:
    for l in get('https://openphish.com/feed.txt').splitlines():
        host = (urlparse(l.strip()).hostname or '').lower()
        if host:
            (ip if is_ip(host) else dom).setdefault(host, 'openphish')
    print('OpenPhish: OK')
except Exception as e:
    print('OpenPhish loi (bo qua):', e)

if OTX_KEY:
    try:
        data = json.loads(get('https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50',
                              {'X-OTX-API-KEY': OTX_KEY}))
        n = 0
        for p in data.get('results', []):
            for i in p.get('indicators', []):
                t = i.get('type')
                v = i.get('indicator', '').strip().lower()
                if t == 'IPv4' and is_ip(v):
                    ip.setdefault(v, 'otx'); n += 1
                elif t in ('domain', 'hostname') and v:
                    dom.setdefault(v, 'otx'); n += 1
                elif t == 'FileHash-MD5' and len(v) == 32:
                    md5.setdefault(v, 'otx'); n += 1
        print('OTX: OK', n, 'IOC')
    except Exception as e:
        print('OTX loi (bo qua):', e)

if os.path.exists(LAB_IOC):
    for r in csv.reader(open(LAB_IOC)):
        if len(r) == 3 and not r[0].startswith('#'):
            target = {'ip': ip, 'domain': dom, 'md5': md5}.get(r[0].strip())
            if target is not None:
                target[r[1].strip().lower()] = clean(r[2])

uid = pwd.getpwnam('wazuh').pw_uid
gid = grp.getgrnam('wazuh').gr_gid
changed = False
for name, data in (('ti-malicious-ip', ip), ('ti-malicious-domain', dom), ('ti-malware-md5', md5)):
    path = os.path.join(LIST_DIR, name)
    body = ''.join('%s:%s\n' % (k, v) for k, v in sorted(data.items()))
    old = open(path).read() if os.path.exists(path) else ''
    if hashlib.sha256(body.encode()).digest() != hashlib.sha256(old.encode()).digest():
        with open(path + '.tmp', 'w') as f:
            f.write(body)
        os.replace(path + '.tmp', path)
        changed = True
    os.chown(path, uid, gid)
    os.chmod(path, 0o660)
    print('%s: %d IOC' % (name, len(data)))

if changed:
    subprocess.run(['systemctl', 'restart', 'wazuh-manager'], check=False)
    print('Da cap nhat, restart wazuh-manager')

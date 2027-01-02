#!/usr/bin/env python3
# Wazuh integration: khi luat 100200 chan mot IP, gui Telegram tin "DA CHAN"
# kem gio bat dau/ket thuc, va hen gio gui tin "DA GO" sau BLOCK_SECONDS.
# Token/chat doc tu file rieng (/var/ossec/etc/ti-tg.token|chat), khong hardcode.
import sys, os, json, time, subprocess, urllib.request, urllib.parse
from datetime import datetime, timedelta

BLOCK_SECONDS = 300
MARK_DIR = '/var/ossec/tmp/ti-block'
TOKEN = open('/var/ossec/etc/ti-tg.token').read().strip()
CHAT  = open('/var/ossec/etc/ti-tg.chat').read().strip()

def tg(text):
    data = urllib.parse.urlencode({'chat_id': CHAT, 'text': text,
                                   'parse_mode': 'HTML'}).encode()
    try:
        urllib.request.urlopen(f'https://api.telegram.org/bot{TOKEN}/sendMessage',
                               data=data, timeout=10)
    except Exception:
        pass

# == Che do hen gio gui tin GO (script tu goi lai chinh no) ==
if len(sys.argv) >= 3 and sys.argv[1] == '__unblock__':
    ip = sys.argv[2]
    time.sleep(BLOCK_SECONDS)
    tg("\u2705 <b>DA GO CHAN IP</b>\n"
       f"IP: <b>{ip}</b>\n"
       f"Luc: {datetime.now():%H:%M:%S %d/%m/%Y}\n"
       f"Ly do: het han tu go ({BLOCK_SECONDS}s)")
    try: os.remove(os.path.join(MARK_DIR, ip))
    except Exception: pass
    sys.exit(0)

# == Che do integration: Wazuh goi kem file alert ==
alert = json.load(open(sys.argv[1]))
d   = alert.get('data', {})
ip  = d.get('src_ip') or d.get('srcip') or '?'
rid = alert.get('rule', {}).get('id', '')

os.makedirs(MARK_DIR, exist_ok=True)
mark = os.path.join(MARK_DIR, ip)
if os.path.exists(mark):
    sys.exit(0)                      # da co timer cho IP nay -> khong gui lai (chong trung)
open(mark, 'w').close()

start = datetime.now()
end   = start + timedelta(seconds=BLOCK_SECONDS)
tg("\U0001F6AB <b>DA CHAN IP (Threat Intelligence)</b>\n"
   f"IP: <b>{ip}</b>\n"
   f"Luat: {rid}\n"
   f"Bat dau: {start:%H:%M:%S %d/%m/%Y}\n"
   f"Ket thuc (tu go): {end:%H:%M:%S %d/%m/%Y}\n"
   f"Thoi luong: {BLOCK_SECONDS}s \u00b7 chan tai IPS")

subprocess.Popen([sys.executable, os.path.abspath(__file__), '__unblock__', ip],
                 start_new_session=True,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

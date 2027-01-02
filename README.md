# SIEM tích hợp AI — Mã nguồn module & triển khai

Gói triển khai hệ thống SIEM tích hợp 3 module AI, hợp nhất cảnh báo qua Telegram.
Bổ sung cho mã nguồn chính `ai-soc-al` (AL): các file đã chỉnh trong quá trình vận hành
và toàn bộ service / script / cấu hình để chạy pipeline trực tuyến.

## Kiến trúc

| Module | Nhiệm vụ | Pipeline |
|---|---|---|
| **Module 1 — Anomaly** | Phát hiện bất thường lưu lượng | IDS SPAN → CICFlowMeter (Java) → Isolation Forest + Autoencoder (CICIDS2017) → enrichment MITRE → Telegram |
| **Module 2 — Alert** | Phân loại ưu tiên cảnh báo IDS | Suricata → Wazuh Indexer → RandomForest (P1/P2/P3) → Telegram; thêm kênh brute-force đăng nhập host (rule 5712) |
| **Module 3 — Malware** | Phát hiện mã độc tĩnh | File PE → đặc trưng EMBER → LightGBM → Telegram + cách ly |

Mọi cảnh báo đi qua `notify.py` (một kênh Telegram, HTML, có ngữ cảnh tài sản + MITRE).

## Cấu trúc gói

```
src/                         # file Python da chinh (dat de len tren ma nguon AL goc)
  common/notify.py           # dinh dang Telegram moi (bo <pre>/nut Copy), notify_event cho M1/M3
  engines/anomaly/infer.py   # classify_anomaly (DoS/scan/brute), gop cap IP, khu nhieu chieu ve
  engines/anomaly/features.py# ALIASES ten cot CICFlowMeter Java v4.0 -> CICIDS2017 (66/66)
  engines/alert/wazuh_indexer.py # them collector brute-force dang nhap host (K6)
deploy/
  services/ai-1/             # al-watch (M2), al-malware (M3), al-anomaly-live (M1)
  services/ids/              # al-capture (bat SPAN), al-ship (day pcap -> ai-1)
  scripts/ai-1/anomaly_live.sh   # vong lap M1: pcap -> cfm -> ingest/run
  scripts/ids/al_ship_loop.sh    # vong lap day pcap qua scp
  scripts/windows/watch_push.ps1 # endpoint Windows -> SMB share
  wazuh/                     # FIM snippet, Active Response (giai doan 2), script ship-malware
  samba/smb.conf.snippet     # chia se incoming/files cho endpoint tha file
```

## Triển khai nhanh

### Máy AI (ai-1, 192.168.10.20)
```bash
# 1) Cap nhat ma nguon (dat cac file trong src/ len vi tri tuong ung cua AL)
#    vd: cp src/common/notify.py /opt/ai-soc-al/src/al/common/notify.py  (+ dong bo ban cai dat)
# 2) Script Module 1
install -m755 deploy/scripts/ai-1/anomaly_live.sh /opt/ai-soc-al/scripts/anomaly_live.sh
# 3) Service
sudo cp deploy/services/ai-1/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now al-watch al-malware al-anomaly-live
```

### Cảm biến IDS (192.168.10.6)
```bash
# Khoa SSH day pcap: ssh-keygen; ssh-copy-id adminal@192.168.10.20
sudo install -m755 deploy/scripts/ids/al_ship_loop.sh /usr/local/bin/al_ship_loop.sh
sudo cp deploy/services/ids/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now al-capture al-ship
```

### Nạp file mã độc cho Module 3 — chọn 1
- **Thủ công:** `al malware scan <file.exe>` hoặc copy vào `data/incoming/files/`.
- **SMB (endpoint Windows):** cài `deploy/samba/smb.conf.snippet`, map ổ, dùng `watch_push.ps1`.
- **Wazuh FIM + Active Response (giai đoạn 2):** `deploy/wazuh/` — FIM canh thư mục, AR `ship-malware` đẩy file về ai-1.

## Cấu hình & bí mật
- Secrets trong `config/.env` (KHÔNG commit): `AL_TELEGRAM_TOKEN`, `AL_TELEGRAM_CHAT`,
  `AL_WAZUH_INDEXER_USER`, `AL_WAZUH_INDEXER_PASS`, `AL_DB_URL`...
- `.gitignore` phải chặn `config/.env`, model nhị phân lớn, dữ liệu pcap/CSV.
- Danh sách tài sản nội bộ (khử nhiễu M1) ở `_PROTECTED_ASSETS` trong `infer.py`.

## Lưu ý
- File `al-watch.service` / `al-malware.service` dựng theo lệnh `al alert watch` / `al malware watch`;
  đối chiếu lại tham số với bản đang chạy trên máy (`cat /etc/systemd/system/al-*.service`) nếu khác.
- `al-capture.service` dùng `%%Y%%m%%d...` (systemd cần `%%` để tcpdump nhận `%Y`); đổi `ens33`
  thành đúng cổng SPAN của IDS, `172.16.1.10` thành IP máy tấn công cần giám sát.
- Lab phải cô lập; tấn công chỉ trong lab. Mã độc xử lý tĩnh, không thực thi.

#!/usr/bin/env bash
# IDS: day cac pcap da dong (tru file moi nhat dang ghi) sang ai-1 bang scp (khoa SSH cua user 'ids')
CAP=/tmp/al_cap
export HOME=/home/ids
while true; do
  newest=$(ls -t "$CAP"/*.pcap 2>/dev/null | head -1)
  for f in "$CAP"/*.pcap; do
    [ -e "$f" ] || continue
    [ "$f" = "$newest" ] && continue
    [ -s "$f" ] || { rm -f "$f" 2>/dev/null; continue; }
    if scp -q -i /home/ids/.ssh/id_ed25519 -o StrictHostKeyChecking=no "$f" adminal@192.168.10.20:/tmp/al_inbox/; then
      rm -f "$f"
    fi
  done
  sleep 5
done

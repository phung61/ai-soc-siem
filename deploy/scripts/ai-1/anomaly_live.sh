#!/usr/bin/env bash
# Module 1 live: lap qua pcap IDS day sang -> CICFlowMeter -> al anomaly ingest/run -> Telegram
INBOX=/tmp/al_inbox; OUT=/tmp/al_live_out
CFMBIN=/home/adminal/CICFlowMeter/build/distributions/CICFlowMeter-4.0/bin
mkdir -p "$INBOX" "$OUT"
cd /opt/ai-soc-al && source .venv/bin/activate
while true; do
  for PCAP in "$INBOX"/*.pcap; do
    [ -e "$PCAP" ] || continue
    ( cd "$CFMBIN" && ./cfm "$PCAP" "$OUT" ) >/dev/null 2>&1
    CSV="$OUT/$(basename "$PCAP")_Flow.csv"
    if [ -s "$CSV" ]; then
      al anomaly ingest "$CSV" --source SURICATA >/dev/null 2>&1
      al anomaly run
    fi
    rm -f "$PCAP" "$CSV"
  done
  sleep 3
done

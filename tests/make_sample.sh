#!/bin/sh
# Copy the pack to <dir> with synthetic rows and build it there, so the rule and query checks always have rows to test.
# Usage: tests/make_sample.sh <dir>
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); mkdir -p "$1"; dir=$(cd "$1" && pwd)
cp -R "$here/build.py" "$here/tools" "$here/tests" "$dir/"; mkdir -p "$dir/suricata"
printf 'domain,dns_sid\n' > "$dir/suricata/sid_map.csv"
head -1 "$here/iocs.csv" > "$dir/iocs.csv"
u=https://vendor.example/report
cat >> "$dir/iocs.csv" <<Z
192.0.2.20,ipv4,c2,block_and_hunt,high,Sample C2 server,Sample,Vendor,$u,2026-12-01,
192.0.2.64-192.0.2.69,ipv4_range,c2,block_and_hunt,high,Sample range,Sample,Vendor,$u,2026-12-01,
192.0.2.90,ipv4,vpn_exit,hunt_only,medium,Sample VPN exit,Sample,Vendor,$u,2026-12-01,
c2.sample.example,domain,c2,block_and_hunt,high,Sample C2 domain,Sample,Vendor,$u,2026-12-01,
Z
cd "$dir" && python3 build.py

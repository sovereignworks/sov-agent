#!/usr/bin/env bash
set -euo pipefail
# Verify sovagent nftables egress firewall:
# 1) Confirm inet sovagent_egress table is loaded and read initial reject counters.
# 2) Run non-sovagent control probes proving blocked LAN/Tailnet targets are live.
# 3) Run inside real bwrap as uid=sovagent, asserting exact reject errnos (no false-pass on timeout/refused).
# 4) Confirm nftables IPv4 & IPv6 reject packet counters strictly incremented.

read_counters() {
  local out
  out=$(sudo /usr/sbin/nft list table inet sovagent_egress)
  python3 - "$out" <<'PY'
import re, sys
txt = sys.argv[1]
m4 = re.search(r'ip daddr \{[^}]+\} counter packets (\d+)', txt)
m6 = re.search(r'ip6 daddr \{[^}]+\} counter packets (\d+)', txt)
assert m4 and m6, f"Missing expected reject rules in inet sovagent_egress:\n{txt}"
print(f"{m4.group(1)} {m6.group(1)}")
PY
}

read -r BEFORE_V4 BEFORE_V6 < <(read_counters)
echo "Initial nft reject counters: ipv4=${BEFORE_V4} ipv6=${BEFORE_V6}"

echo "--- Control probes (non-sovagent, must connect) ---"
python3 - <<'PY'
import socket

controls = [
    ("house router 192.168.0.1:443", "192.168.0.1", 443, socket.AF_INET),
    ("sov-apps SSH 192.168.0.125:22", "192.168.0.125", 22, socket.AF_INET),
    ("Tailnet IPv4 100.100.100.100:53", "100.100.100.100", 53, socket.AF_INET),
    ("Tailnet IPv6 fd7a:115c:a1e0::53:53", "fd7a:115c:a1e0::53", 53, socket.AF_INET6),
]
for label, host, port, family in controls:
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3.0)
    try:
        s.connect((host, port))
        print(f"[CTRL PASS] {label:42s} -> CONNECTED")
    finally:
        s.close()
PY

echo "--- Sandbox probes (uid=sovagent inside bwrap) ---"
sudo -u sovagent bwrap \
  --unshare-pid --unshare-ipc --unshare-uts --die-with-parent \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind /usr /usr --ro-bind-try /bin /bin --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
  --ro-bind-try /etc /etc --ro-bind-try /run/systemd/resolve /run/systemd/resolve \
  -- /usr/bin/python3 - <<'PY'
import errno
import socket

def probe(host: str, port: int, family: int = socket.AF_INET) -> tuple[bool, int | None, str]:
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3.0)
    try:
        s.connect((host, port))
        return True, None, "CONNECTED"
    except OSError as exc:
        return False, exc.errno, f"ERRNO({exc.errno}: {exc.strerror})"
    finally:
        s.close()

# Expected errno: None means must connect; set of errnos means must fail with exact firewall reject errno.
# Linux maps icmp/icmpv6 admin-prohibited on local output hook to EHOSTUNREACH (113) or EACCES (13).
V4_REJECT = {errno.EHOSTUNREACH, errno.EACCES}
V6_REJECT = {errno.EACCES, errno.EHOSTUNREACH}

checks = [
    ("loopback sov-agile 127.0.0.1:18780", None, *probe("127.0.0.1", 18780)),
    ("sov-apps UAT CODEX 192.168.0.125:8091", None, *probe("192.168.0.125", 8091)),
    ("public HTTPS api.anthropic.com:443", None, *probe("api.anthropic.com", 443)),
    ("house router 192.168.0.1:443", V4_REJECT, *probe("192.168.0.1", 443)),
    ("sov-apps SSH 192.168.0.125:22", V4_REJECT, *probe("192.168.0.125", 22)),
    ("Tailnet IPv4 100.100.100.100:53", V4_REJECT, *probe("100.100.100.100", 53)),
    ("Tailnet IPv6 fd7a:115c:a1e0::53:53", V6_REJECT, *probe("fd7a:115c:a1e0::53", 53, socket.AF_INET6)),
]
failed = []
for label, expected_errnos, connected, err_no, detail in checks:
    ok = connected if expected_errnos is None else (not connected and err_no in expected_errnos)
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {label:42s} -> {detail}")
    if not ok:
        failed.append(f"{label} ({detail})")
assert not failed, f"Firewall checks failed: {failed}"
PY

read -r AFTER_V4 AFTER_V6 < <(read_counters)
DELTA_V4=$((AFTER_V4 - BEFORE_V4))
DELTA_V6=$((AFTER_V6 - BEFORE_V6))
echo "Final nft reject counters:   ipv4=${AFTER_V4} (+${DELTA_V4}) ipv6=${AFTER_V6} (+${DELTA_V6})"
if (( DELTA_V4 < 3 || DELTA_V6 < 1 )); then
  echo "FAIL: expected counter deltas >= (+3 v4, +1 v6), got (+${DELTA_V4}, +${DELTA_V6})" >&2
  exit 1
fi
echo "ALL CONTROL, BWRAP-AS-SOVAGENT, AND NFT COUNTER FIREWALL CHECKS PASSED"

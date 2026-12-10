#!/usr/bin/env bash
set -euo pipefail
# Verify sovagent nftables egress firewall from inside a real bwrap sandbox as user sovagent.
exec sudo -u sovagent bwrap \
  --unshare-pid --unshare-ipc --unshare-uts --die-with-parent \
  --proc /proc --dev /dev --tmpfs /tmp \
  --ro-bind /usr /usr --ro-bind-try /bin /bin --ro-bind-try /lib /lib --ro-bind-try /lib64 /lib64 \
  --ro-bind-try /etc /etc --ro-bind-try /run/systemd/resolve /run/systemd/resolve \
  -- /usr/bin/python3 - <<'PY'
import socket

def probe(host: str, port: int, family: int = socket.AF_INET) -> tuple[bool, str]:
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3.0)
    try:
        s.connect((host, port))
        return True, "CONNECTED"
    except OSError as exc:
        return False, f"BLOCKED({exc.errno}: {exc.strerror})"
    finally:
        s.close()

checks = [
    ("loopback sov-agile 127.0.0.1:18780", True, *probe("127.0.0.1", 18780)),
    ("sov-apps UAT CODEX 192.168.0.125:8091", True, *probe("192.168.0.125", 8091)),
    ("public HTTPS api.anthropic.com:443", True, *probe("api.anthropic.com", 443)),
    ("house router 192.168.0.1:443", False, *probe("192.168.0.1", 443)),
    ("sov-apps SSH 192.168.0.125:22", False, *probe("192.168.0.125", 22)),
    ("Tailnet IPv4 100.100.100.100:53", False, *probe("100.100.100.100", 53)),
    ("Tailnet IPv6 fd7a:115c:a1e0::1:443", False, *probe("fd7a:115c:a1e0::1", 443, socket.AF_INET6)),
]
failed = []
for label, expect_ok, actual_ok, detail in checks:
    status = "PASS" if actual_ok == expect_ok else "FAIL"
    print(f"[{status}] {label:42s} -> {detail}")
    if actual_ok != expect_ok:
        failed.append(label)
assert not failed, f"Firewall checks failed: {failed}"
print("ALL 7 LIVE BWRAP-AS-SOVAGENT FIREWALL CHECKS PASSED")
PY

"""Regression tests for the client entry points, using synthetic settings."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1] / "amnezia-wireguard/rootfs"
TEMPLATE = ROOT / "usr/share/amneziawg-client/config.jq"
OPTIONS = {
    "client": {
        "address": "192.0.2.1/32",
        "dns": ["192.0.2.53"],
        "private_key": "test-private",
        "header_protection_key": "test-header",
        "peer": {
            "public_key": "test-public",
            "preshared_key": "test-preshared",
            "allowed_ips": ["192.0.2.2/32"],
            "endpoint": "example.invalid:51820",
            "persistent_keepalive": "25",
        },
    }
}


class ClientTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.options = self.tmp / "options.json"
        self.options.write_text(json.dumps(OPTIONS))

    def entrypoint(self, path):
        script = (ROOT / path).read_text()
        return script.replace("/data/options.json", str(self.options)).replace(
            "/etc/amnezia/amneziawg", str(self.tmp / "config")
        ).replace("/usr/share/amneziawg-client/config.jq", str(TEMPLATE))

    def test_config_legacy_boundaries_and_masking(self):
        command = ["bash", "-c", self.entrypoint("etc/cont-init.d/config.sh")]
        config = self.tmp / "config/wg0.conf"
        for mtu in (None, 1280, 1420):
            options = json.loads(json.dumps(OPTIONS))
            if mtu is not None:
                options["client"]["mtu"] = mtu
            self.options.write_text(json.dumps(options))
            result = subprocess.run(command, capture_output=True, text=True, check=True)
            generated = config.read_text()
            self.assertIn(f"MTU = {mtu or 1280}\n", generated)
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            for field in ("test-private", "test-public", "test-header", "test-preshared"):
                self.assertIn(field, generated)
                self.assertNotIn(field, result.stdout + result.stderr)
        for mtu in (1279, 1421, 1280.5):
            options["client"]["mtu"] = mtu
            self.options.write_text(json.dumps(options))
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(config.read_text(), generated)

    def test_status_uses_only_public_peer_statistics(self):
        script = self.entrypoint("etc/services.d/api/run")
        mock = """
awg() {
    case "$3" in
      endpoints) printf 'wg0\\tpeer-a\\t127.0.0.1:1234\\nwg1\\tpeer-a\\t127.0.0.1:9876\\n' ;;
      transfer) printf 'wg0\\tpeer-a\\t3\\t5\\nwg1\\tpeer-a\\t7\\t9\\n' ;;
      latest-handshakes) printf 'wg0\\tpeer-a\\t11\\nwg1\\tpeer-a\\t13\\n' ;;
      *) exit 1 ;;
    esac
}
"""
        result = subprocess.run(
            ["bash", "-c", mock + script.split("declare -a peers")[0] + "\npeer_rows"],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(result.stdout.splitlines(), [
            "peer-a\t127.0.0.1:1234\t11\t3\t5",
            "peer-a\t127.0.0.1:9876\t13\t7\t9",
        ])

    def run_watchdog(self, samples, keepalive="25-35", mark="0xca6c"):
        options = json.loads(json.dumps(OPTIONS))
        options["client"]["peer"]["persistent_keepalive"] = keepalive
        self.options.write_text(json.dumps(options))
        (self.tmp / "samples").write_text("\n".join(samples) + "\n")
        (self.tmp / "events").write_text("")
        (self.tmp / "tick").write_text("0")
        scripts = {
            "sleep": """
tick=$(($(cat tick) + 1))
echo "$tick" > tick
sed -n "${tick}p" samples > sample
if [ ! -s sample ]; then kill -TERM "$PPID"; fi
""",
            "ip": """
case "$*" in
  'link show dev wg0') test -e link ;;
  '-o link show up dev wg0') echo UP ;;
  '-o address show dev wg0') echo '1: wg0 inet 192.0.2.1/32' ;;
  *) exit 1 ;;
esac
""",
            "awg-quick": """
case "$1" in
  up) touch link; echo up >> events ;;
  down) rm -f link; echo down >> events ;;
  strip)
    if grep -q strip_error sample; then echo test-private >&2; exit 1; fi
    printf '%s\\n' '[Interface]' 'PrivateKey = test-private' '[Peer]' \\
      'PublicKey = test-public' 'PresharedKey = test-preshared' \\
      'Endpoint = example.invalid:51820' "PersistentKeepalive = $KEEPALIVE"
    ;;
  *) exit 1 ;;
esac
""",
            "awg": """
sample=$(cat sample)
case "$*" in
  'show wg0 peers')
    if [ "$sample" = foreign ]; then echo other; else echo test-public; fi ;;
  'show wg0 latest-handshakes')
    case "$sample" in
      error) exit 1 ;;
      invalid) echo 'test-public invalid' ;;
      fresh) echo "test-public $(date +%s)" ;;
      recent) echo "test-public $(($(date +%s) - 300))" ;;
      zero) echo 'test-public 0' ;;
      *) echo 'test-public 1' ;;
    esac ;;
  'show wg0 fwmark') echo "$MARK" ;;
  'set wg0 peer test-public endpoint example.invalid:51820')
    echo "resolve $(cat tick)" >> events
    if [ "$sample" = recovered ]; then echo fresh > sample; fi
    if [ "$sample" = dns_error ]; then echo test-private >&2; exit 1; fi ;;
  'setconf wg0 /dev/stdin')
    cat > applied
    echo "reset $(cat tick)" >> events
    if [ "$sample" = apply_error ]; then echo test-private >&2; exit 1; fi ;;
  *) exit 1 ;;
esac
""",
        }
        for name, body in scripts.items():
            path = self.tmp / name
            path.write_text("#!/bin/sh\n" + body)
            path.chmod(0o700)
        result = subprocess.run(
            ["bash", "-c", self.entrypoint("etc/services.d/wireguard/run")],
            cwd=self.tmp, timeout=10, capture_output=True, text=True, check=True,
            env={**os.environ, "PATH": f"{self.tmp}:{os.environ['PATH']}",
                 "MARK": mark, "KEEPALIVE": keepalive},
        )
        for key in ("test-private", "test-public", "test-preshared"):
            self.assertNotIn(key, result.stdout + result.stderr)
        events = (self.tmp / "events").read_text().splitlines()
        self.assertEqual(events[0], "up")
        self.assertEqual(events[-1], "down")
        self.assertEqual(events.count("down"), 1)
        return events[1:-1]

    def test_stalled_peer_recovery_and_backoff(self):
        events = self.run_watchdog(["stale"] * 4 + ["zero"] * 13 + ["fresh"] + ["stale"] * 4)
        resets = [event for event in events if event.startswith("reset")]
        self.assertEqual(resets, ["reset 4", "reset 12", "reset 22"])
        self.assertIn("resolve 1", events)
        self.assertNotIn("resolve 18", events)
        config = (self.tmp / "applied").read_text().splitlines()
        for line in ("FwMark = 0xca6c", "ListenPort = 0", "PrivateKey = test-private",
                     "PresharedKey = test-preshared", "Endpoint = example.invalid:51820",
                     "PersistentKeepalive = 25-35"):
            self.assertIn(line, config)

    def test_no_handshake_at_boot_and_failed_attempt(self):
        events = self.run_watchdog(["zero"] * 3 + ["apply_error"] + ["zero"] * 8, mark="off")
        self.assertIn("reset 4", events)
        self.assertIn("reset 12", events)
        self.assertIn("FwMark = off\n", (self.tmp / "applied").read_text())

    def test_safe_watchdog_skips(self):
        for keepalive in ("0", "off", ""):
            with self.subTest(keepalive=keepalive):
                events = self.run_watchdog(["stale"] * 5, keepalive)
                self.assertFalse(any(event.startswith("reset") for event in events))
        self.assertEqual(self.run_watchdog(["recent"] * 5, "150-180"), [])
        for issue in ("fresh", "recovered", "error", "invalid", "foreign", "dns_error", "strip_error"):
            with self.subTest(issue=issue):
                events = self.run_watchdog(["stale"] * 3 + [issue] + ["fresh"])
                self.assertFalse(any(event.startswith("reset") for event in events))
                if issue == "foreign":
                    self.assertNotIn("resolve 4", events)

    def test_reconnect_and_clean_shutdown(self):
        scripts = {
            "sleep": "exec /bin/sleep 0.02",
            "ip": """
case "$*" in
  'link show dev wg0') test -e link ;;
  '-o link show up dev wg0') test ! -e down && echo UP || true ;;
  '-o address show dev wg0') echo '1: wg0 inet 192.0.2.1/32' ;;
  'link set dev wg0 up') rm -f down; echo lift >> events ;;
  *) exit 1 ;;
esac""",
            "awg-quick": """
echo "$1" >> events
# Simulate a parser that includes sensitive input in an error.
if [ -e offline ]; then echo test-private >&2; exit 1; fi
case "$1" in up) touch link ;; down) rm -f link ;; esac""",
            "awg": """
case "$*" in
  'show wg0 peers') if [ -e foreign ]; then echo other; else echo test-public; fi ;;
  'show wg0 latest-handshakes') test -e link || exit 1; echo 'test-public 0' ;;
  'set wg0 peer test-public endpoint example.invalid:51820') echo resolve >> events ;;
  *) exit 1 ;;
esac""",
        }
        for name, body in scripts.items():
            f = self.tmp / name
            f.write_text("#!/bin/sh\n" + body + "\n")
            f.chmod(0o700)
        events = self.tmp / "events"
        events.touch()
        def await_event(name, count=1):
            until = time.monotonic() + 5
            while time.monotonic() < until:
                if events.read_text().splitlines().count(name) >= count:
                    return
                time.sleep(0.01)
            self.fail(f"Missing event {name} ({count})")
        for marker in ("link", "foreign", "offline"):
            (self.tmp / marker).touch()
        with (self.tmp / "log").open("w+") as log:
            proc = subprocess.Popen(
                ["bash", "-c", self.entrypoint("etc/services.d/wireguard/run")],
                cwd=self.tmp, env={**os.environ, "PATH": f"{self.tmp}:{os.environ['PATH']}"},
                stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                until = time.monotonic() + 5
                while "another configuration" not in (self.tmp / "log").read_text():
                    self.assertLess(time.monotonic(), until)
                    time.sleep(0.01)
                self.assertEqual(events.read_text(), "")
                (self.tmp / "link").unlink()
                (self.tmp / "foreign").unlink()
                await_event("up")
                (self.tmp / "offline").unlink()
                await_event("resolve")
                (self.tmp / "down").touch()
                await_event("lift")
                count = events.read_text().splitlines().count("up")
                (self.tmp / "link").unlink()
                await_event("up", count + 1)
                await_event("resolve", 3)
                proc.terminate()
                self.assertEqual(proc.wait(timeout=3), 0)
                self.assertFalse((self.tmp / "link").exists())
                log.seek(0)
                output = log.read()
                self.assertNotIn("test-private", output)
                self.assertNotIn("test-public", output)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()

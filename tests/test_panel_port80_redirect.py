"""engine.panel_port80_redirect: the gateway-IP port-80 -> dashboard redirect is optional."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import yaml

from core import config as cfg_mod
from quota.startup_health import NFT_TABLE, drop_panel_port80_redirect

REPO = Path(__file__).resolve().parents[1]
CARRY = REPO / "scripts" / "config_carry.py"
SETUP = REPO / "scripts" / "setup_gateway_kali.sh"

FRESH = """engine:
  enabled: true
  topology: lan
  panel_port80_redirect: true
web:
  port: 8080
"""
OLD_OFF = """engine:
  enabled: true
  topology: lan
  panel_port80_redirect: false
web:
  port: 8080
"""
OLD_NO_KEY = """engine:
  enabled: true
  topology: lan
web:
  port: 8080
"""


def _carry(*args: str) -> str:
    r = subprocess.run([sys.executable, "-I", str(CARRY), *args],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_default_is_on_and_yaml_can_turn_it_off(tmp_path):
    assert cfg_mod.EngineConfig().panel_port80_redirect is True
    p = tmp_path / "c.yaml"
    p.write_text(OLD_OFF)
    assert cfg_mod.load_config(p).engine.panel_port80_redirect is False
    p.write_text(OLD_NO_KEY)
    assert cfg_mod.load_config(p).engine.panel_port80_redirect is True


def test_repo_config_template_documents_the_key():
    data = yaml.safe_load((REPO / "config.yaml").read_text())
    assert data["engine"]["panel_port80_redirect"] is True


def test_carry_defaults_report_the_admins_choice(tmp_path):
    p = tmp_path / "old.yaml"
    p.write_text(OLD_OFF)
    assert "PANEL_PORT80_REDIRECT=false" in _carry("defaults", str(p)).splitlines()
    p.write_text(OLD_NO_KEY)
    assert "PANEL_PORT80_REDIRECT" not in _carry("defaults", str(p))


def test_update_keeps_redirect_off_even_though_script_writes_true(tmp_path):
    old, new = tmp_path / "old.yaml", tmp_path / "new.yaml"
    old.write_text(OLD_OFF)
    new.write_text(FRESH)
    _carry("merge", str(old), str(new))
    assert yaml.safe_load(new.read_text())["engine"]["panel_port80_redirect"] is False


def _render_rule(value: str | None) -> str:
    """Run the setup script's own PANEL_PORT80_REDIRECT/PORT80_RULE lines."""
    text = SETUP.read_text()
    a = text.index('PANEL_PORT80_REDIRECT="${PANEL_PORT80_REDIRECT:-true}"')
    b = text.index("esac", a) + len("esac")
    c = text.index('if [ "$PANEL_PORT80_REDIRECT" = true ]; then')
    d = text.index("\nfi\n", c) + len("\nfi\n")
    env_line = f"PANEL_PORT80_REDIRECT={value}\n" if value is not None else ""
    script = ("CLIENT_IP=192.168.2.1\n" + env_line + text[a:b] + "\n" + text[c:d]
              + '\nprintf "%s" "$PORT80_RULE"\n')
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_setup_script_writes_the_rule_only_when_enabled():
    assert "ip daddr 192.168.2.1 tcp dport 80 redirect to :8080" in _render_rule(None)
    assert "ip daddr 192.168.2.1 tcp dport 80 redirect to :8080" in _render_rule("true")
    for off in ("false", "no", "off", "0"):
        out = _render_rule(off)
        assert "tcp dport 80" not in out and "redirect to" not in out
        assert out.lstrip().startswith("#")


def test_setup_script_template_uses_the_variable_and_writes_the_key():
    text = SETUP.read_text()
    assert "        $PORT80_RULE\n    }" in text
    assert "panel_port80_redirect: $PANEL_PORT80_REDIRECT" in text
    assert "PANEL_PORT80_REDIRECT)" in text      # carried from the old config
    assert subprocess.run(["bash", "-n", str(SETUP)]).returncode == 0


class _Nft:
    LISTING = """table inet quota_nat {
\tchain prerouting {
\t\ttype nat hook prerouting priority dstnat; policy accept;
\t\tip saddr 192.168.2.0/24 udp dport 53 redirect to :53 # handle 4
\t\tip6 saddr fd00::/64 tcp dport 53 redirect to :53 # handle 7
\t\tip daddr 192.168.2.1 tcp dport 80 redirect to :8080 # handle 9
\t}
}"""

    def __init__(self, code: int = 0):
        self.calls: list[list[str]] = []
        self.code = code

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["nft", "-a"]:
            return self.code, self.LISTING
        return 0, ""


def test_startup_removes_only_the_gateway_port80_rule():
    nft = _Nft()
    assert drop_panel_port80_redirect(nft) == 1
    deletes = [c for c in nft.calls if c[:3] == ["nft", "delete", "rule"]]
    assert deletes == [["nft", "delete", "rule", *NFT_TABLE.split(), "prerouting", "handle", "9"]]


def test_startup_removal_is_a_noop_without_the_chain():
    nft = _Nft(code=1)
    assert drop_panel_port80_redirect(nft) == 0
    assert all(c[:3] != ["nft", "delete", "rule"] for c in nft.calls)


def test_run_py_only_drops_the_rule_when_the_option_is_off():
    src = (REPO / "run.py").read_text()
    assert re.search(r"if not getattr\(self\.cfg\.engine, \"panel_port80_redirect\", True\):\s+"
                     r"from quota\.startup_health import drop_panel_port80_redirect", src)

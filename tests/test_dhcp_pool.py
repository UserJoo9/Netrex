"""DHCP pool range (issue #156): validation, file patching, transactional apply."""
import pytest

from quota import dhcp_pool as dp

GW, MASK = "192.168.2.1", "255.255.255.0"


def norm(start="192.168.2.100", end="192.168.2.200", static=None):
    return dp.normalize({"pool_start": start, "pool_end": end},
                        gateway_ip=GW, subnet_mask=MASK, static_ips=static or [])


def test_normalize_ok_no_warnings():
    cfg = norm()
    assert cfg["pool_start"] == "192.168.2.100"
    assert cfg["warnings"] == []


@pytest.mark.parametrize("start,end", [
    ("192.168.3.100", "192.168.3.200"),   # outside LAN
    ("192.168.2.200", "192.168.2.100"),   # start after end
    ("192.168.2.0", "192.168.2.200"),     # network address
    ("192.168.2.100", "192.168.2.255"),   # broadcast
    ("not-an-ip", "192.168.2.200"),
    ("", "192.168.2.200"),
])
def test_normalize_rejects(start, end):
    with pytest.raises(ValueError):
        norm(start, end)


def test_normalize_warns_gateway_and_static_overlap():
    cfg = norm("192.168.2.1", "192.168.2.200", static=["192.168.2.50", "192.168.2.250"])
    assert any("gateway" in w for w in cfg["warnings"])
    assert any("192.168.2.50" in w and "192.168.2.250" not in w
               for w in cfg["warnings"])


CONF = """interface=enp1s0
dhcp-range=192.168.2.100,192.168.2.200,255.255.255.0,24h
dhcp-sequential-ip
dhcp-range=set:guestvlan,10.255.1.50,10.255.1.250,255.255.255.0,2h
dhcp-range=fd00:da7a:2::100,fd00:da7a:2::ffff,slaac,ra-names,12h
dhcp-option=3,192.168.2.1
"""


def test_patch_gateway_conf_only_main_range():
    out = dp.patch_gateway_conf(CONF, norm("192.168.2.110", "192.168.2.190"),
                                subnet_mask=MASK, lease_hours=24)
    assert "dhcp-range=192.168.2.110,192.168.2.190,255.255.255.0,24h" in out
    assert "dhcp-sequential-ip" in out
    assert "set:guestvlan,10.255.1.50" in out
    assert "fd00:da7a:2::100" in out
    assert "192.168.2.100,192.168.2.200" not in out


def test_patch_gateway_conf_appends_when_missing():
    out = dp.patch_gateway_conf("interface=enp1s0\n", norm(),
                                subnet_mask=MASK, lease_hours=12)
    assert "dhcp-range=192.168.2.100,192.168.2.200,255.255.255.0,12h" in out


YAML = """web:
  port: 8080
dhcp:
  gateway_ip: 192.168.2.1
  pool_start: 192.168.2.100   # first
  pool_end: 192.168.2.200
engine:
  enabled: true
"""


def test_patch_config_yaml_replaces_in_dhcp_section():
    out = dp.patch_config_yaml(YAML, norm("192.168.2.110", "192.168.2.190"))
    assert "pool_start: 192.168.2.110" in out
    assert "pool_end: 192.168.2.190" in out
    assert "gateway_ip: 192.168.2.1" in out and "port: 8080" in out


def test_patch_config_yaml_inserts_missing_keys():
    out = dp.patch_config_yaml("dhcp:\n  gateway_ip: 192.168.2.1\n", norm())
    assert "pool_start: 192.168.2.100" in out
    out = dp.patch_config_yaml("web:\n  port: 8080\n", norm())
    assert "dhcp:\n  pool_start: 192.168.2.100" in out


class FakeRun:
    def __init__(self, fail_test=False, active=True):
        self.calls = []
        self.fail_test = fail_test
        self.active = active

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[:2] == ["dnsmasq", "--test"]:
            return (1, "bad config") if self.fail_test else (0, "")
        if argv[:2] == ["systemctl", "is-active"]:
            return (0, "") if self.active else (3, "")
        return (0, "")


def make(tmp_path, run):
    conf = tmp_path / "quota-gateway.conf"; conf.write_text(CONF)
    yml = tmp_path / "config.yaml"; yml.write_text(YAML)
    return dp.DhcpPool(run=run, gateway_conf_path=conf,
                       config_yaml_path=yml), conf, yml


def test_apply_writes_both_files_and_restarts(tmp_path):
    run = FakeRun()
    pool, conf, yml = make(tmp_path, run)
    assert pool.apply(norm("192.168.2.110", "192.168.2.190"),
                      subnet_mask=MASK, lease_hours=24)
    assert "192.168.2.110" in conf.read_text()
    assert "pool_start: 192.168.2.110" in yml.read_text()
    assert ["systemctl", "restart", "dnsmasq"] in run.calls


def test_apply_idempotent_no_restart(tmp_path):
    run = FakeRun()
    pool, conf, yml = make(tmp_path, run)
    assert pool.apply(norm(), subnet_mask=MASK, lease_hours=24)
    assert run.calls == []


def test_apply_rolls_back_both_files_on_dnsmasq_failure(tmp_path):
    run = FakeRun(fail_test=True)
    pool, conf, yml = make(tmp_path, run)
    assert not pool.apply(norm("192.168.2.110", "192.168.2.190"),
                          subnet_mask=MASK, lease_hours=24)
    assert conf.read_text() == CONF
    assert yml.read_text() == YAML
    assert "rolled back" in pool.last_error

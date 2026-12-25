"""Tests for the DNS rules list paging (Security -> DNS & ad blocking).

The rules list is searched and paged on the SERVER (``q``/``limit``/
``offset`` on ``GET /api/dns/rules``) — the tab must never fetch every row
and slice client-side, because one imported blocklist can be tens of
thousands of rows. These tests assert statically that the tab asks the
server for one page and that the search/group strings exist in both i18n
files. The pager helper's own node tests still run: the helper stays for
other lists even though this tab no longer slices with it.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "web"
PAGER_TEST = UI / "js" / "core" / "pager.test.mjs"
SECURITY_DNS = UI / "js" / "pages" / "securityDns.js"

PAGE_KEYS = ("dns.page.prev", "dns.page.next", "dns.page.of",
             "dns.search", "dns.group.imported", "dns.import.ip")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_pager_node_tests_pass():
    res = subprocess.run(
        ["node", "--test", str(PAGER_TEST)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_rules_list_is_paged_on_the_server_not_fetched_whole():
    src = SECURITY_DNS.read_text(encoding="utf-8")
    assert "pageSlice(" not in src, "rules list is sliced client-side again"
    assert 'api.get("/api/dns/rules")' not in src, "rules fetched unpaged"
    assert "limit" in src and "offset" in src and '"q"' in src
    assert "/api/dns/rules/group" in src


def test_pager_i18n_keys_exist_in_both_languages():
    for lang in ("en", "ar"):
        txt = (UI / "js" / "i18n" / f"{lang}.js").read_text(encoding="utf-8")
        for key in PAGE_KEYS:
            assert re.search(rf'"{re.escape(key)}"\s*:', txt), f"{key} missing in {lang}.js"

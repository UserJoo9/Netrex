"""Tests for the DNS rules pagination (Security -> DNS & ad blocking).

The rules list is paginated client-side, 50 rows per page, in
``web/js/pages/securityDns.js`` using the pure helper in
``web/js/core/pager.js``. These tests run the node helper tests and assert
statically that the rules rows are sliced (no bare ``dns.rules.map``) and
that the pager strings exist in both i18n files.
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

PAGE_KEYS = ("dns.page.prev", "dns.page.next", "dns.page.of")


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_pager_node_tests_pass():
    res = subprocess.run(
        ["node", "--test", str(PAGER_TEST)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_rules_list_is_sliced_not_rendered_whole():
    src = SECURITY_DNS.read_text(encoding="utf-8")
    assert "dns.rules.map(" not in src, "rules list is rendered without paging"
    assert "pageSlice(" in src
    assert "pageCount(" in src


def test_pager_i18n_keys_exist_in_both_languages():
    for lang in ("en", "ar"):
        txt = (UI / "js" / "i18n" / f"{lang}.js").read_text(encoding="utf-8")
        for key in PAGE_KEYS:
            assert re.search(rf'"{re.escape(key)}"\s*:', txt), f"{key} missing in {lang}.js"

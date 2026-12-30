"""Every release must carry its own notes.

The release body is the CHANGELOG section for the tagged version; a missing
section used to mean the release notes were nothing but install instructions,
which is what the panel then showed as raw Markdown.
"""

from __future__ import annotations

from pathlib import Path

from quota.version import __version__

ROOT = Path(__file__).resolve().parent.parent


def test_the_current_version_has_a_changelog_section():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{__version__}]" in text, (
        f"CHANGELOG.md has no section for {__version__}: write the notes "
        "before tagging, the release body is built from them")


def test_the_changelog_section_is_not_empty():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    start = text.index(f"## [{__version__}]")
    rest = text[start:].split("\n## [", 1)[0]
    body = [ln for ln in rest.splitlines()[1:] if ln.strip()]
    assert len(body) >= 3, "the changelog section is too thin to be release notes"


def test_the_release_workflow_reads_the_changelog():
    wf = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "CHANGELOG.md" in wf
    assert "has no '## [${VER}]' section" in wf, (
        "the workflow must fail loudly when a release has no notes")
    assert "sudo apt install ./netrex_" not in wf, (
        "install instructions belong in the README, not in every release body")

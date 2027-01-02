"""
Unit test for the checksum-refresh parser (offline). Verifies it pulls the
right expert-bundle hashes out of a real-shaped sums file.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "refresh_checksums.py"
_spec = importlib.util.spec_from_file_location("refresh_checksums", _SCRIPT)
refresh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(refresh)  # type: ignore[union-attr]


SAMPLE_SUMS = """\
2592f79bd726d978a2253815e3d0dcbd45e767a473c28aeebe49754e9626dc35  tor-expert-bundle-windows-i686-16.0.4.tar.gz
a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7  tor-expert-bundle-linux-x86_64-16.0.4.tar.gz
e0d3c391e5e94a9052e2a88c3d37548923b6f4a1b6011645d399a0ee7932ce98  tor-expert-bundle-linux-aarch64-16.0.4.tar.gz
ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0  tor-expert-bundle-macos-x86_64-16.0.4.tar.gz
cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8  tor-expert-bundle-macos-aarch64-16.0.4.tar.gz
a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9  tor-expert-bundle-windows-x86_64-16.0.4.tar.gz
deadbeef  some-other-file.txt
"""


def test_parse_sums_picks_supported_platforms():
    shas = refresh.parse_sums(SAMPLE_SUMS, "16.0.4")
    assert set(shas) == set(refresh.PLATFORMS)
    assert shas["linux-x86_64"] == \
        "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7"
    assert shas["macos-aarch64"] == \
        "cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8"


def test_parse_sums_missing_platform_raises():
    partial = "\n".join(
        ln for ln in SAMPLE_SUMS.splitlines() if "macos-aarch64" not in ln
    )
    with pytest.raises(SystemExit):
        refresh.parse_sums(partial, "16.0.4")


def _fake_gpg_env(monkeypatch, returncode: int, stdout: str, stderr: str = ""):
    import subprocess

    monkeypatch.setattr(refresh, "_have_gpg", lambda: True)
    monkeypatch.setattr(refresh, "_key_present", lambda: True)
    monkeypatch.setattr(
        refresh.subprocess, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, returncode, stdout, stderr),
    )


def test_gpg_verify_accepts_validsig_from_pinned_primary(monkeypatch):
    subkey = "A" * 40
    stdout = (
        "[GNUPG:] GOODSIG 4E2C6E8793298290 Tor Browser Developers\n"
        f"[GNUPG:] VALIDSIG {subkey} 2026-01-01 1767225600 0 4 0 22 8 00 "
        f"{refresh.TOR_SIGNING_FPR}\n"
    )
    _fake_gpg_env(monkeypatch, 0, stdout)
    refresh.gpg_verify(b"sums", b"sig")  # must not raise


def test_gpg_verify_rejects_wrong_signer(monkeypatch):
    other = "B" * 40
    stdout = (
        "[GNUPG:] GOODSIG 0123456789ABCDEF Somebody Else\n"
        f"[GNUPG:] VALIDSIG {other} 2026-01-01 1767225600 0 4 0 22 8 00 {other}\n"
    )
    _fake_gpg_env(monkeypatch, 0, stdout)
    with pytest.raises(SystemExit):
        refresh.gpg_verify(b"sums", b"sig")


def test_gpg_verify_rejects_fpr_only_in_error_text(monkeypatch):
    # Fingerprint appearing in an error message must not count as a VALIDSIG.
    stdout = "[GNUPG:] ERRSIG 4E2C6E8793298290 1 8 00 1767225600 9\n"
    stderr = f"gpg: key {refresh.TOR_SIGNING_FPR}: no valid signature\n"
    _fake_gpg_env(monkeypatch, 2, stdout, stderr)
    with pytest.raises(SystemExit):
        refresh.gpg_verify(b"sums", b"sig")


def test_gpg_verify_rejects_nonzero_exit(monkeypatch):
    # Even a VALIDSIG line must not pass if gpg itself reports failure
    # (e.g. expired key with older gpg semantics).
    stdout = (
        f"[GNUPG:] VALIDSIG {'A' * 40} 2026-01-01 1767225600 0 4 0 22 8 00 "
        f"{refresh.TOR_SIGNING_FPR}\n"
    )
    _fake_gpg_env(monkeypatch, 1, stdout)
    with pytest.raises(SystemExit):
        refresh.gpg_verify(b"sums", b"sig")


def test_update_table_replacement_keeps_following_entries_valid(tmp_path):
    shas = {plat: "ab" * 32 for plat in refresh.PLATFORMS}
    old_entry = '    "15.0.17": {\n        "linux-x86_64": "%s",\n    },\n' % ("cd" * 32)
    next_entry = '    "16.0.1": {\n        "linux-x86_64": "%s",\n    },\n' % ("ef" * 32)
    path = tmp_path / "tor_checksums.py"
    path.write_text(
        "CHECKSUMS: dict[str, dict[str, str]] = {\n" + old_entry + next_entry + "}\n"
    )

    refresh.update_table("15.0.17", shas, path=path)

    ns: dict = {}
    exec(compile(path.read_text(), str(path), "exec"), ns)  # must stay valid Python
    assert ns["CHECKSUMS"]["15.0.17"] == shas
    assert ns["CHECKSUMS"]["16.0.1"]["linux-x86_64"] == "ef" * 32


def test_update_table_inserts_new_version(tmp_path):
    shas = {plat: "12" * 32 for plat in refresh.PLATFORMS}
    path = tmp_path / "tor_checksums.py"
    path.write_text(
        "CHECKSUMS: dict[str, dict[str, str]] = {\n"
        '    "15.0.17": {\n        "linux-x86_64": "%s",\n    },\n' % ("cd" * 32)
        + "}\n"
    )

    refresh.update_table("16.0.1", shas, path=path)

    ns: dict = {}
    exec(compile(path.read_text(), str(path), "exec"), ns)
    assert ns["CHECKSUMS"]["16.0.1"] == shas
    assert "15.0.17" in ns["CHECKSUMS"]


def test_parse_sums_reproduces_committed_table():
    # The parser over the committed 16.0.4 sums must reproduce exactly what is
    # already baked into tor_checksums.py — the "no manual updates" guarantee.
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from basic_tor import tor_checksums

    shas = refresh.parse_sums(SAMPLE_SUMS, "16.0.4")
    assert shas == tor_checksums.CHECKSUMS["16.0.4"]

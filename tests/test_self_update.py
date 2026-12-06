"""core.self_update: only a verified download is ever swapped in."""
import hashlib
import io
from types import SimpleNamespace as NS

import pytest

from core import self_update as su

REPO = "vraku3/Windows_client_tool"
BASE = f"https://github.com/{REPO}/releases/download/v9.9.9/"
PAYLOAD = b"MZ" + b"x" * 5000


class _Resp(io.BytesIO):
    headers = {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _result(sha_text=None, size=len(PAYLOAD), exe_url=BASE + su.EXE_ASSET):
    assets = {su.EXE_ASSET: (exe_url, size)}
    if sha_text is not None:
        assets[su.SHA_ASSET] = (BASE + su.SHA_ASSET, len(sha_text))
    return NS(latest_version="9.9.9", assets=assets)


@pytest.fixture
def served(monkeypatch):
    files = {}
    monkeypatch.setattr(su, "_open", lambda url: _Resp(files[url]))
    return files


def _good_sha():
    return f"{hashlib.sha256(PAYLOAD).hexdigest()}  {su.EXE_ASSET}\n"


def test_parse_sha256_accepts_the_workflow_format_and_a_bare_hash():
    h = "a" * 64
    assert su.parse_sha256(f"{h}  {su.EXE_ASSET}\r\n") == h
    assert su.parse_sha256(h.upper()) == h
    with pytest.raises(su.UpdateRefused):
        su.parse_sha256(f"{h}  some-other.exe")
    with pytest.raises(su.UpdateRefused):
        su.parse_sha256("not a hash")


def test_a_verified_download_is_kept(tmp_path, served):
    served[BASE + su.SHA_ASSET] = _good_sha().encode()
    served[BASE + su.EXE_ASSET] = PAYLOAD
    seen = []
    path = su.download_verified(_result(_good_sha()), REPO, str(tmp_path), progress=seen.append)
    assert open(path, "rb").read() == PAYLOAD
    assert seen[-1] == 100


def test_a_wrong_checksum_leaves_nothing_behind(tmp_path, served):
    bad = f"{'0' * 64}  {su.EXE_ASSET}\n"
    served[BASE + su.SHA_ASSET] = bad.encode()
    served[BASE + su.EXE_ASSET] = PAYLOAD
    with pytest.raises(su.UpdateRefused, match="checksum"):
        su.download_verified(_result(bad), REPO, str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_a_short_download_is_refused(tmp_path, served):
    served[BASE + su.SHA_ASSET] = _good_sha().encode()
    served[BASE + su.EXE_ASSET] = PAYLOAD[:100]
    with pytest.raises(su.UpdateRefused, match="incomplete"):
        su.download_verified(_result(_good_sha()), REPO, str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_no_published_checksum_means_no_install(tmp_path, served):
    with pytest.raises(su.UpdateRefused, match="no checksum"):
        su.download_verified(_result(None), REPO, str(tmp_path))


def test_only_this_repos_release_urls_are_fetched(tmp_path, served):
    served[BASE + su.SHA_ASSET] = _good_sha().encode()
    with pytest.raises(su.UpdateRefused, match="outside the release"):
        su.download_verified(_result(_good_sha(), exe_url="https://evil.example/x.exe"),
                             REPO, str(tmp_path))


def test_a_cancelled_download_removes_its_file(tmp_path, served):
    served[BASE + su.SHA_ASSET] = _good_sha().encode()
    served[BASE + su.EXE_ASSET] = PAYLOAD
    with pytest.raises(su.UpdateRefused, match="cancelled"):
        su.download_verified(_result(_good_sha()), REPO, str(tmp_path), is_cancelled=lambda: True)
    assert list(tmp_path.iterdir()) == []


def test_running_from_source_cannot_self_update():
    ok, why = su.can_self_update()
    assert not ok and "source" in why


def test_helper_script_quotes_paths_and_keeps_a_way_back():
    script = su.helper_script(r"C:\Apps\O'Neil\WinClientTool-Portable.exe",
                              r"C:\Apps\O'Neil\WinClientTool-Portable.exe.download",
                              1234, "9.9.9; rm -rf", r"C:\log.txt")
    assert r"'C:\Apps\O''Neil\WinClientTool-Portable.exe'" in script
    assert r"'C:\Apps\O''Neil\WinClientTool-Portable.previous.exe'" in script
    assert "Wait-Process -Id 1234" in script
    assert "rm -rf" not in script and "9.9.9rm-rf" in script
    assert "rolling back" in script

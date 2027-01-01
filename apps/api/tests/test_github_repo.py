from __future__ import annotations

import io
import tarfile
from collections.abc import Sequence

import httpx
import pytest

from integrations.github_repo import (
    RepoFetchError,
    fetch_public_github_repo,
    parse_public_github_repo,
    validate_git_ref,
)


def _make_tar_gz(entries: Sequence[tuple[str, bytes | None, str]]) -> bytes:
    """Build a tar.gz buffer. Kind is 'file', 'dir', 'symlink', 'hardlink'."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                archive.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = "repo-main/src/app.py"
                archive.addfile(info)
            else:
                payload = data or b""
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def test_parse_public_github_repo_and_validate_ref() -> None:
    assert parse_public_github_repo("https://github.com/acme/demo-repo") == ("acme", "demo-repo")
    assert parse_public_github_repo("https://github.com/acme/demo-repo.git") == (
        "acme",
        "demo-repo",
    )
    assert parse_public_github_repo("acme/demo-repo") == ("acme", "demo-repo")

    for bad_repo in (
        "http://github.com/acme/demo",
        "https://evil.com/acme/demo",
        "https://github.com/acme/demo?tab=readme",
        "https://github.com/acme/demo#top",
        "https://user@github.com/acme/demo",
        "../demo",
        "acme/..",
        "only-one-segment",
    ):
        with pytest.raises(RepoFetchError):
            parse_public_github_repo(bad_repo)

    assert validate_git_ref("main") == "main"
    assert validate_git_ref("release/v1.2-rc1") == "release/v1.2-rc1"
    for bad_ref in ("", "../main", "a//b", "/main", "main/", "main.lock", "bad ref"):
        with pytest.raises(RepoFetchError):
            validate_git_ref(bad_ref)


@pytest.mark.anyio
async def test_fetch_follows_codeload_redirect_and_skips_oversized_single_file() -> None:
    tarball = _make_tar_gz(
        [
            ("acme-demo-abc123/", None, "dir"),
            ("acme-demo-abc123/.patchpilot.yml", b"max_retries: 2\n", "file"),
            ("acme-demo-abc123/src/app.py", b"def ok() -> int:\n    return 1\n", "file"),
            ("acme-demo-abc123/big.csv", b"x" * 300_000, "file"),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(
                302,
                headers={"Location": "https://codeload.github.com/acme/demo/legacy.tar.gz/main"},
            )
        if request.url.host == "codeload.github.com":
            return httpx.Response(200, content=tarball)
        return httpx.Response(404)

    ws = await fetch_public_github_repo(
        "https://github.com/acme/demo",
        ref="main",
        transport=httpx.MockTransport(handler),
    )
    assert ws.repo_id == "acme/demo"
    assert sorted(ws.files) == [".patchpilot.yml", "src/app.py"]


@pytest.mark.anyio
async def test_fetch_blocks_ssrf_redirects_and_too_many_hops() -> None:
    def bad_host(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(302, headers={"Location": "https://evil.example.com/archive.tgz"})

    with pytest.raises(RepoFetchError, match="disallowed host"):
        await fetch_public_github_repo(
            "acme/demo", transport=httpx.MockTransport(bad_host)
        )

    def http_downgrade(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(302, headers={"Location": "http://codeload.github.com/a/b"})

    with pytest.raises(RepoFetchError, match="non-HTTPS"):
        await fetch_public_github_repo(
            "acme/demo", transport=httpx.MockTransport(http_downgrade)
        )

    def loop_redirect(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(302, headers={"Location": "https://api.github.com/repos/acme/demo/tarball"})

    with pytest.raises(RepoFetchError, match="Too many redirects"):
        await fetch_public_github_repo(
            "acme/demo", transport=httpx.MockTransport(loop_redirect)
        )


@pytest.mark.anyio
async def test_fetch_rejects_symlinks_hardlinks_traversal_and_limits() -> None:
    for bad_tar in (
        _make_tar_gz([("wrap/evil", None, "symlink")]),
        _make_tar_gz([("wrap/evil", None, "hardlink")]),
        _make_tar_gz([("wrap/../../escape.py", b"x = 1\n", "file")]),
        _make_tar_gz([("/etc/passwd", b"root\n", "file")]),
    ):
        with pytest.raises(RepoFetchError):
            await fetch_public_github_repo(
                "acme/demo",
                transport=httpx.MockTransport(
                    lambda _req, data=bad_tar: httpx.Response(200, content=data)
                ),
            )

    small_tar = _make_tar_gz(
        [
            ("wrap/a.py", b"a" * 100, "file"),
            ("wrap/b.py", b"b" * 100, "file"),
        ]
    )
    # Compressed cap enforcement.
    with pytest.raises(RepoFetchError, match="compressed limit"):
        await fetch_public_github_repo(
            "acme/demo",
            max_compressed_bytes=10,
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=small_tar)),
        )

    # Uncompressed cap enforcement.
    with pytest.raises(RepoFetchError, match="uncompressed limit"):
        await fetch_public_github_repo(
            "acme/demo",
            max_uncompressed_bytes=120,
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=small_tar)),
        )

    # Entry count cap (inode bomb guard).
    with pytest.raises(RepoFetchError, match="entry limit"):
        await fetch_public_github_repo(
            "acme/demo",
            max_entries=1,
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=small_tar)),
        )

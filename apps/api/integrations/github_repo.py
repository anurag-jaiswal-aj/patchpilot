from __future__ import annotations

import re
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import urljoin, urlparse

import httpx

from agent.workspace import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES,
    LoadedWorkspace,
    load_workspace,
)

MAX_COMPRESSED_BYTES = 15 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 30 * 1024 * 1024
MAX_TAR_ENTRIES = 5_000
MAX_REDIRECTS = 3
_STREAM_CHUNK_BYTES = 65_536
_ALLOWED_REDIRECT_HOSTS = frozenset({"api.github.com", "codeload.github.com"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,127}$")


class RepoFetchError(RuntimeError):
    """Raised when fetching or safely extracting a public GitHub repository fails."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_public_github_repo(repo_url: str) -> tuple[str, str]:
    raw = repo_url.strip()
    if not raw or "\x00" in raw or "?" in raw or "#" in raw or "@" in raw:
        raise RepoFetchError(f"Invalid GitHub repository URL: {repo_url!r}")

    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
            raise RepoFetchError("Only https://github.com/<owner>/<repo> URLs are allowed")
        path = parsed.path.strip("/")
    else:
        path = raw.strip("/")

    if path.endswith(".git"):
        path = path[:-4]

    parts = path.split("/")
    if len(parts) != 2:
        raise RepoFetchError(f"Invalid GitHub repository reference: {repo_url!r}")
    owner, repo = parts
    if owner in {".", ".."} or repo in {".", ".."}:
        raise RepoFetchError(f"Invalid GitHub repository reference: {repo_url!r}")
    if not _REPO_PART_RE.match(owner) or not _REPO_PART_RE.match(repo):
        raise RepoFetchError(f"Invalid GitHub repository reference: {repo_url!r}")
    return owner, repo


def validate_git_ref(ref: str) -> str:
    cleaned = ref.strip()
    if not cleaned:
        raise RepoFetchError("Git ref must not be empty")
    if (
        ".." in cleaned
        or "//" in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or cleaned.endswith(".lock")
        or not _GIT_REF_RE.match(cleaned)
    ):
        raise RepoFetchError(f"Invalid Git ref: {ref!r}")
    return cleaned


def _validate_redirect_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise RepoFetchError("Blocked non-HTTPS redirect from GitHub archive", status_code=502)
    if parsed.username or parsed.password or parsed.port not in {None, 443}:
        raise RepoFetchError("Blocked redirect with disallowed credentials/port", status_code=502)
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_REDIRECT_HOSTS:
        raise RepoFetchError(f"Blocked redirect to disallowed host: {host!r}", status_code=502)
    return url


def _safe_member_rel_path(member_name: str) -> PurePosixPath | None:
    if not member_name or "\x00" in member_name or "\\" in member_name:
        raise RepoFetchError(f"Unsafe archive entry path: {member_name!r}", status_code=400)
    raw_path = PurePosixPath(member_name)
    if raw_path.is_absolute() or ".." in raw_path.parts:
        raise RepoFetchError(f"Unsafe archive entry path: {member_name!r}", status_code=400)
    if len(raw_path.parts) <= 1:
        return None
    stripped_parts = raw_path.parts[1:]
    if any(part in {"", ".", ".."} for part in stripped_parts):
        raise RepoFetchError(f"Unsafe archive entry path: {member_name!r}", status_code=400)
    return PurePosixPath(*stripped_parts)


def _extract_tarball_safely(
    tarball_path: Path,
    extract_root: Path,
    *,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    max_entries: int = MAX_TAR_ENTRIES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> None:
    root_resolved = extract_root.resolve()
    total_extracted = 0
    entry_count = 0

    try:
        with tarfile.open(tarball_path, mode="r:gz") as archive:
            for member in archive:
                entry_count += 1
                if entry_count > max_entries:
                    raise RepoFetchError(
                        f"Repository archive exceeds max entry limit ({max_entries})",
                        status_code=413,
                    )

                # Skip PAX headers used by GitHub tarballs.
                if member.type in (tarfile.XHDTYPE, tarfile.XGLTYPE):
                    continue

                if member.issym() or member.islnk():
                    raise RepoFetchError(
                        f"Rejected symlink/hardlink in repository archive: {member.name!r}",
                        status_code=400,
                    )
                if not (member.isdir() or member.isfile()):
                    raise RepoFetchError(
                        f"Rejected unsupported entry type in archive: {member.name!r}",
                        status_code=400,
                    )

                rel_path = _safe_member_rel_path(member.name)
                if rel_path is None:
                    continue

                target = (root_resolved / rel_path).resolve()
                if not target.is_relative_to(root_resolved) or target == root_resolved:
                    raise RepoFetchError(
                        f"Archive entry escapes extraction directory: {member.name!r}",
                        status_code=400,
                    )

                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                # Fast-fail declared sizes against bombs; skip >256 KiB single files.
                if member.size < 0:
                    raise RepoFetchError(
                        f"Invalid archive file size: {member.name!r}",
                        status_code=400,
                    )
                if member.size > max_file_bytes:
                    continue
                if total_extracted + member.size > max_uncompressed_bytes:
                    raise RepoFetchError(
                        "Repository archive exceeds uncompressed limit "
                        f"({max_uncompressed_bytes} bytes)",
                        status_code=413,
                    )

                extracted_obj = archive.extractfile(member)
                if extracted_obj is None:
                    continue

                target.parent.mkdir(parents=True, exist_ok=True)
                written_for_file = 0
                skip_oversized = False
                with extracted_obj, target.open("wb") as out:
                    while True:
                        chunk = extracted_obj.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        written_for_file += len(chunk)
                        if written_for_file > max_file_bytes:
                            skip_oversized = True
                            break
                        total_extracted += len(chunk)
                        if total_extracted > max_uncompressed_bytes:
                            raise RepoFetchError(
                                "Repository archive exceeds uncompressed limit "
                                f"({max_uncompressed_bytes} bytes)",
                                status_code=413,
                            )
                        out.write(chunk)
                if skip_oversized:
                    target.unlink(missing_ok=True)
    except (tarfile.TarError, OSError) as exc:
        raise RepoFetchError(
            f"Corrupt or unreadable repository archive: {exc}",
            status_code=502,
        ) from exc


async def fetch_public_github_repo(
    repo_url: str,
    *,
    ref: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout_seconds: float = 20.0,
    max_compressed_bytes: int = MAX_COMPRESSED_BYTES,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
    max_entries: int = MAX_TAR_ENTRIES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> LoadedWorkspace:
    owner, repo = parse_public_github_repo(repo_url)
    validated_ref = validate_git_ref(ref) if ref and ref.strip() else None
    url = f"https://api.github.com/repos/{owner}/{repo}/tarball"
    if validated_ref:
        url = f"{url}/{validated_ref}"

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "PatchPilot/1.0",
    }

    with tempfile.TemporaryDirectory(prefix="patchpilot-gh-") as tmpdir:
        tmp_root = Path(tmpdir)
        tarball_path = tmp_root / "repo.tar.gz"
        extract_root = tmp_root / "src"
        extract_root.mkdir(parents=True, exist_ok=True)

        async with httpx.AsyncClient(
            headers=headers,
            transport=transport,
            timeout=timeout_seconds,
            follow_redirects=False,
        ) as client:
            current_url = url
            for hop in range(MAX_REDIRECTS + 1):
                async with client.stream("GET", current_url) as resp:
                    if resp.status_code in _REDIRECT_STATUSES:
                        if hop >= MAX_REDIRECTS:
                            raise RepoFetchError(
                                "Too many redirects fetching GitHub archive",
                                status_code=502,
                            )
                        location = resp.headers.get("location")
                        if not location:
                            raise RepoFetchError(
                                "GitHub archive redirect missing Location header",
                                status_code=502,
                            )
                        current_url = _validate_redirect_url(urljoin(current_url, location))
                        continue

                    if resp.status_code == 404:
                        raise RepoFetchError(
                            f"Public repository or ref not found: {owner}/{repo}"
                            + (f"@{validated_ref}" if validated_ref else ""),
                            status_code=404,
                        )
                    if resp.status_code >= 400:
                        raise RepoFetchError(
                            f"GitHub archive download failed with HTTP {resp.status_code}",
                            status_code=502,
                        )

                    raw_len = resp.headers.get("content-length")
                    if raw_len and raw_len.isdigit() and int(raw_len) > max_compressed_bytes:
                        raise RepoFetchError(
                            "Repository archive exceeds compressed limit "
                            f"({max_compressed_bytes} bytes)",
                            status_code=413,
                        )

                    received = 0
                    with tarball_path.open("wb") as out:
                        async for chunk in resp.aiter_bytes(_STREAM_CHUNK_BYTES):
                            received += len(chunk)
                            if received > max_compressed_bytes:
                                raise RepoFetchError(
                                    "Repository archive exceeds compressed limit "
                                    f"({max_compressed_bytes} bytes)",
                                    status_code=413,
                                )
                            out.write(chunk)
                    break

        _extract_tarball_safely(
            tarball_path,
            extract_root,
            max_uncompressed_bytes=max_uncompressed_bytes,
            max_entries=max_entries,
            max_file_bytes=max_file_bytes,
        )
        return load_workspace(
            extract_root,
            repo_id=f"{owner}/{repo}",
            max_file_bytes=max_file_bytes,
            max_files=max_files,
        )

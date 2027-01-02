from __future__ import annotations

import contextlib
import logging
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from agent.languages import validate_node_test_command
from agent.test_reports import (
    ReportFormat,
    TestReportSummary,
    detect_report_format,
    inject_report_args,
    read_safe_report_file,
)
from sandbox.base import (
    ExecutionResult,
    IsolationMode,
    SandboxConfig,
    SandboxPathError,
    SandboxProvider,
)
from sandbox.docker_impl import _truncate_output, validate_relative_path

logger = logging.getLogger(__name__)

_SAFE_ENV_KEYS = ("PATH", "HOME", "VIRTUAL_ENV", "LANG", "LC_ALL", "TMPDIR")
TARGET_PYTHON_ENV = "PATCHPILOT_TARGET_PYTHON"
TARGET_PATH_ENV = "PATCHPILOT_TARGET_PATH"
TARGET_VIRTUAL_ENV = "PATCHPILOT_TARGET_VIRTUAL_ENV"

_DOCKER_ONLY_SKIP_PREFIXES = (
    "/",
    "/usr",
    "/opt",
    "/lib",
    "/lib64",
    "/etc",
    "/bin",
    "/sbin",
    "/tmp",
    "/var",
    "/proc",
    "/sys",
    "/dev",
    "/mnt",
)


def build_scrubbed_env(
    *,
    workdir: str,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a secret-scrubbed allowlist environment for CI runner subprocesses."""
    source = os.environ if base_env is None else base_env
    scrubbed: dict[str, str] = {}

    for key in _SAFE_ENV_KEYS:
        val = source.get(key)
        if val is not None:
            scrubbed[key] = val

    # Prefer consumer repo PATH / VIRTUAL_ENV captured before `uv run` activates PatchPilot's venv.
    if TARGET_PATH_ENV in source and source[TARGET_PATH_ENV]:
        scrubbed["PATH"] = source[TARGET_PATH_ENV]
    if TARGET_VIRTUAL_ENV in source:
        if source[TARGET_VIRTUAL_ENV]:
            scrubbed["VIRTUAL_ENV"] = source[TARGET_VIRTUAL_ENV]
        else:
            scrubbed.pop("VIRTUAL_ENV", None)

    scrubbed["PYTHONDONTWRITEBYTECODE"] = "1"
    scrubbed["PYTHONUNBUFFERED"] = "1"
    scrubbed["PYTHONPATH"] = workdir

    if extra_env:
        scrubbed.update(extra_env)
    return scrubbed


_NODE_BIN_PATHS = frozenset({"./node_modules/.bin/vitest", "./node_modules/.bin/jest"})


def _normalize_ci_command(command: Sequence[str], *, python_bin: str | None) -> list[str]:
    cmd = list(command)
    if not cmd:
        raise ValueError("Sandbox command must not be empty")
    if cmd[0] == "pytest":
        interpreter = python_bin or sys.executable
        return [interpreter, "-m", "pytest", *cmd[1:]]
    if cmd[0] in {"npx", "npm", "node"} or cmd[0] in _NODE_BIN_PATHS:
        return validate_node_test_command(cmd)
    if cmd[0] in {"vitest", "jest"}:
        return validate_node_test_command(["npx", "--no-install", *cmd])
    return cmd


_ProbeRunner = Callable[..., subprocess.CompletedProcess[bytes]]
_ProbeKind = Literal["linux_isolated_nobody"]

_NOBODY_UID = 65534
_NOBODY_GID = 65534

_SENSITIVE_ENV_NAMES = frozenset(
    {
        "GITHUB_TOKEN",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "PATCHPILOT_API_TOKEN",
        "PATCHPILOT_SIGNING_PRIVATE_KEY",
        "E2B_API_KEY",
        "VERCEL_TOKEN",
        "DATABASE_URL",
        "DATABASE_URL_UNPOOLED",
    }
)

_CHILD_WORKDIR = "/mnt/work"
_CHILD_REPORT_DIR = "/mnt/report"

_MOUNT_ISOLATION_SCRIPT = r"""
set -eu
umask 022
if [ -x /sbin/ip ]; then
  /sbin/ip link set lo up 2>/dev/null || true
elif [ -x /usr/sbin/ip ]; then
  /usr/sbin/ip link set lo up 2>/dev/null || true
elif command -v ip >/dev/null 2>&1; then
  ip link set lo up 2>/dev/null || true
fi
mount --make-rprivate /
mount -t tmpfs -o mode=0755,size=64m tmpfs /mnt
HOST_ROOT="$1"; MOUNT_DST="$2"; CHILD_WORK="$3"; HOST_REPORT="$4"; shift 4
mkdir -p "$MOUNT_DST" /mnt/report
chmod 0755 "$MOUNT_DST"
mount --bind "$HOST_ROOT" "$MOUNT_DST"
mkdir -p "$CHILD_WORK"
mount --bind "$HOST_REPORT" /mnt/report
chmod 0777 "$CHILD_WORK" /mnt/report

NM_N="$1"; shift
ni=0
while [ "$ni" -lt "$NM_N" ]; do
  nm_src="$1"; nm_dst="$2"; shift 2
  mkdir -p "/mnt/nm_$ni"
  mount --bind "$nm_src" "/mnt/nm_$ni"
  mount -o remount,ro,bind "/mnt/nm_$ni"
  eval "NM_DST_$ni=\$nm_dst"
  ni=$((ni + 1))
done

RO_N="$1"; shift
i=0
while [ "$i" -lt "$RO_N" ]; do
  rp="$1"; shift
  mkdir -p "/mnt/ro_$i"
  mount --bind "$rp" "/mnt/ro_$i"
  mount -o remount,ro,bind "/mnt/ro_$i"
  eval "RO_PATH_$i=\$rp"
  i=$((i + 1))
done

mount -t tmpfs -o mode=1777,size=64m tmpfs /tmp
if [ -d /var/tmp ]; then
  mount -t tmpfs -o mode=1777,size=16m tmpfs /var/tmp
fi
if [ -d /dev/shm ]; then
  mount -t tmpfs -o mode=1777,size=16m tmpfs /dev/shm
fi

M_N="$1"; shift
j=0
while [ "$j" -lt "$M_N" ]; do
  mp="$1"; shift
  if [ -d "$mp" ]; then
    mount -t tmpfs -o mode=0755,size=1m tmpfs "$mp"
  fi
  eval "MASK_PATH_$j=\$mp"
  j=$((j + 1))
done

k=0
while [ "$k" -lt "$RO_N" ]; do
  eval "rp=\$RO_PATH_$k"
  mkdir -p "$rp"
  mount --bind "/mnt/ro_$k" "$rp"
  mount -o remount,ro,bind "$rp"
  k=$((k + 1))
done

m=0
while [ "$m" -lt "$M_N" ]; do
  eval "mp=\$MASK_PATH_$m"
  if [ -d "$mp" ]; then
    mount -o remount,ro "$mp"
  fi
  m=$((m + 1))
done

mount -o remount,bind,ro /
if [ -r /proc/mounts ]; then
  awk '{print $2}' /proc/mounts | while IFS= read -r submp; do
    case "$submp" in
      /|/mnt|/mnt/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*)
        continue
        ;;
    esac
    mount -o remount,bind,ro "$submp" 2>/dev/null || true
  done
fi

nk=0
while [ "$nk" -lt "$NM_N" ]; do
  eval "nm_dst=\$NM_DST_$nk"
  mkdir -p "/mnt/ov_u_$nk" "/mnt/ov_w_$nk" "$nm_dst"
  if mount -t overlay overlay \
    -o "lowerdir=/mnt/nm_$nk,upperdir=/mnt/ov_u_$nk,workdir=/mnt/ov_w_$nk" \
    "$nm_dst" 2>/dev/null; then
    if [ ! -L "$nm_dst" ] && [ -d "$nm_dst" ]; then
      chmod 0755 "$nm_dst"
      for sub in .vite-temp .vite .mf .vitest-cache .cache; do
        if [ -L "/mnt/nm_$nk/$sub" ] || [ -L "$nm_dst/$sub" ]; then
          continue
        fi
        if [ -e "$nm_dst/$sub" ] && [ ! -d "$nm_dst/$sub" ]; then
          continue
        fi
        if [ ! -e "$nm_dst/$sub" ]; then
          mkdir "$nm_dst/$sub" 2>/dev/null || continue
        fi
        if [ ! -L "$nm_dst/$sub" ] && [ -d "$nm_dst/$sub" ]; then
          chmod 0777 "$nm_dst/$sub"
        fi
      done
    fi
  else
    mount --bind "/mnt/nm_$nk" "$nm_dst"
    mount -o remount,ro,bind "$nm_dst"
  fi
  nk=$((nk + 1))
done

cd "$CHILD_WORK"
exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- env -i "$@"
""".strip()


def _detect_git_root(start: Path) -> Path | None:
    cur = start.resolve()
    for candidate in (cur, *cur.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def _is_top_level_system_dir(path: Path) -> bool:
    posix = path.as_posix()
    return posix in _DOCKER_ONLY_SKIP_PREFIXES or len(path.parts) <= 1


_EXTRA_HOST_MASK_DIRS = ("/srv", "/root", "/home", "/var/www", "/media")


def _collect_mask_paths(base_env: Mapping[str, str]) -> list[str]:
    raw_candidates: list[str] = list(_EXTRA_HOST_MASK_DIRS)
    for key in ("HOME", "GITHUB_WORKSPACE", "RUNNER_TEMP"):
        val = (base_env.get(key) or "").strip()
        if val:
            raw_candidates.append(val)
    git_root = _detect_git_root(Path.cwd())
    if git_root is not None:
        raw_candidates.append(str(git_root))

    resolved: list[Path] = []
    for raw in raw_candidates:
        if "\x00" in raw or "\n" in raw:
            continue
        p = Path(raw).resolve()
        if not p.is_dir() or _is_top_level_system_dir(p):
            continue
        # /tmp and /var/tmp are wiped unconditionally by tmpfs; no separate mask needed.
        if p.is_relative_to(Path("/tmp")) or p.is_relative_to(Path("/var/tmp")):
            continue
        resolved.append(p)

    # Collapse nested paths so parent tmpfs already masks descendants cleanly.
    unique_sorted = sorted(set(resolved), key=lambda item: len(item.parts))
    top_level: list[Path] = []
    for item in unique_sorted:
        if any(item == parent or item.is_relative_to(parent) for parent in top_level):
            continue
        top_level.append(item)
    return [str(p) for p in top_level]


def _collect_ro_rebinds(
    mask_paths: Sequence[str],
    base_env: Mapping[str, str],
    binary: str,
) -> list[str]:
    mask_objs = [Path(m) for m in mask_paths]
    if not mask_objs:
        return []
    candidates: list[str] = [
        sys.prefix,
        sys.exec_prefix,
        sys.base_prefix,
        sys.base_exec_prefix,
    ]
    venv_val = (base_env.get("VIRTUAL_ENV") or "").strip()
    if venv_val:
        candidates.append(venv_val)

    resolved_bin_str = binary
    if binary and not os.path.isabs(binary) and not binary.startswith("./"):
        found = shutil.which(binary, path=base_env.get("PATH"))
        if found:
            resolved_bin_str = found
    if resolved_bin_str and not resolved_bin_str.startswith("./"):
        candidates.append(os.path.dirname(os.path.dirname(os.path.abspath(resolved_bin_str))))
        with contextlib.suppress(OSError):
            candidates.append(os.path.dirname(os.path.dirname(os.path.realpath(resolved_bin_str))))

    with contextlib.suppress(OSError):
        candidates.append(os.path.dirname(os.path.dirname(os.path.realpath(sys.executable))))

    for prefix_str in (sys.prefix, venv_val):
        if not prefix_str:
            continue
        cfg_path = Path(prefix_str) / "pyvenv.cfg"
        with contextlib.suppress(OSError):
            for line in cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if "=" in line and line.split("=", 1)[0].strip().lower() == "home":
                    home_dir = line.split("=", 1)[1].strip()
                    if home_dir:
                        p_home = Path(home_dir)
                        candidates.append(
                            str(p_home.parent if p_home.name == "bin" else p_home)
                        )

    selected: list[Path] = []
    for raw in candidates:
        if not raw or "\x00" in raw or "\n" in raw:
            continue
        p = Path(os.path.abspath(raw))
        if not p.is_dir():
            continue
        if any(p != m and p.is_relative_to(m) for m in mask_objs):
            selected.append(p)

    unique = sorted(set(selected), key=lambda item: len(item.parts))
    out: list[Path] = []
    for p in unique:
        if any(p == parent or p.is_relative_to(parent) for parent in out):
            continue
        out.append(p)
    return [str(p) for p in out]


def _resolve_child_workdir(
    working_dir: Path | None,
    repo_root: Path | None,
) -> tuple[str, str, Path | None, Path | None]:
    if working_dir is None:
        return _CHILD_WORKDIR, "", None, repo_root
    resolved_wd = working_dir.resolve()
    resolved_root = repo_root.resolve() if repo_root is not None else _detect_git_root(resolved_wd)
    if (
        resolved_root is not None
        and resolved_wd != resolved_root
        and resolved_wd.is_relative_to(resolved_root)
    ):
        rel = resolved_wd.relative_to(resolved_root).as_posix()
        if (
            rel
            and rel != "."
            and "\x00" not in rel
            and "\n" not in rel
            and ".." not in rel.split("/")
        ):
            return f"/mnt/ws/{rel}", rel, resolved_wd, resolved_root
    return _CHILD_WORKDIR, "", resolved_wd, resolved_root


_SEED_SKIP_DIRS = frozenset({".git", ".venv", "venv", "env", "node_modules", "__pycache__"})
_WRITABLE_DATA_SUFFIXES = (".db", ".sqlite", ".sqlite3")


def _stage_seed_repo_files(
    *,
    seed_repo_dir: Path,
    root_path: Path,
    rel_workdir: str,
    files: Mapping[str, str],
    fs_isolated: bool,
) -> None:
    resolved_seed = seed_repo_dir.resolve()
    resolved_root = root_path.resolve()
    if not resolved_seed.is_dir():
        return
    clean_workdir = rel_workdir.strip("/")
    work_prefix = f"{clean_workdir}/" if clean_workdir else ""
    work_root = (resolved_root / clean_workdir) if clean_workdir else resolved_root
    work_root.mkdir(parents=True, exist_ok=True)
    if fs_isolated:
        cur = work_root
        while cur != resolved_root:
            os.chmod(cur, 0o777 if cur == work_root else 0o755)
            cur = cur.parent

    for entry in resolved_seed.rglob("*"):
        if entry.is_symlink() or not entry.is_file():
            continue
        rel = entry.relative_to(resolved_seed)
        if any(
            part in _SEED_SKIP_DIRS
            or part == ".env"
            or part.startswith(".env.")
            for part in rel.parts
        ):
            continue
        rel_posix = rel.as_posix()
        if work_prefix and rel_posix.startswith(work_prefix):
            inner_rel = rel_posix[len(work_prefix) :]
            if inner_rel in files:
                continue
        elif not work_prefix and rel_posix in files:
            continue

        dest = (resolved_root / rel).resolve()
        if not dest.is_relative_to(resolved_root):
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry, dest)
        if fs_isolated:
            inside_work = dest.is_relative_to(work_root)
            parent = dest.parent
            while parent != resolved_root:
                os.chmod(parent, 0o777 if parent.is_relative_to(work_root) else 0o755)
                parent = parent.parent
            file_mode = (
                0o666
                if (inside_work and dest.suffix.lower() in _WRITABLE_DATA_SUFFIXES)
                else 0o644
            )
            os.chmod(dest, file_mode)


def _collect_node_modules_mounts(
    cmd0: str,
    *,
    working_dir: Path | None,
    repo_root: Path | None,
    child_workdir: str,
) -> list[tuple[str, str]]:
    if cmd0 not in {"npx", "npm", "node", "vitest", "jest"} and cmd0 not in _NODE_BIN_PATHS:
        return []
    if working_dir is None:
        return []
    mounts: list[tuple[str, str]] = []
    seen_srcs: set[Path] = set()

    wd_nm = working_dir / "node_modules"
    if wd_nm.is_dir():
        resolved_wd_nm = wd_nm.resolve()
        if "\x00" not in str(resolved_wd_nm) and "\n" not in str(resolved_wd_nm):
            seen_srcs.add(resolved_wd_nm)
            mounts.append((str(resolved_wd_nm), f"{child_workdir}/node_modules"))

    if repo_root is not None:
        root_nm = repo_root / "node_modules"
        if root_nm.is_dir():
            resolved_root_nm = root_nm.resolve()
            if (
                resolved_root_nm not in seen_srcs
                and "\x00" not in str(resolved_root_nm)
                and "\n" not in str(resolved_root_nm)
            ):
                dst = (
                    "/mnt/ws/node_modules"
                    if child_workdir.startswith("/mnt/ws/")
                    else f"{child_workdir}/node_modules"
                )
                mounts.append((str(resolved_root_nm), dst))
    return mounts


class CIRunnerSandboxProvider(SandboxProvider):
    """Ephemeral GitHub Actions runner sandbox using linux mount/PID/NET namespaces + nobody."""

    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        allow_host_exec: bool = False,
        require_network_isolation: bool = False,
        python_bin: str | None = None,
        base_env: Mapping[str, str] | None = None,
        working_dir: Path | None = None,
        repo_root: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        platform: str | None = None,
        probe_runner: _ProbeRunner | None = None,
    ) -> None:
        self._config = config or SandboxConfig()
        self._allow_host_exec = allow_host_exec
        self._require_network_isolation = require_network_isolation
        self._base_env = base_env
        resolved_python = python_bin
        if not resolved_python:
            env_source = os.environ if base_env is None else base_env
            resolved_python = env_source.get(TARGET_PYTHON_ENV) or None
        self._python_bin = resolved_python
        (
            self._child_workdir,
            self._rel_workdir,
            self._working_dir,
            self._repo_root,
        ) = _resolve_child_workdir(working_dir, repo_root)
        self._seed_repo_dir: Path | None = None
        self._clock = clock
        self._platform = sys.platform if platform is None else platform
        self._probe_runner: _ProbeRunner = probe_runner or subprocess.run
        self._isolation_cache: dict[str, _ProbeKind | None] = {}

    def set_seed_repo_dir(self, seed_repo_dir: Path | None) -> None:
        self._seed_repo_dir = seed_repo_dir.resolve() if seed_repo_dir is not None else None

    def _run_probe(self, cmd: list[str], env: Mapping[str, str]) -> bool:
        try:
            completed: Any = self._probe_runner(
                cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError):
            return False
        return bool(getattr(completed, "returncode", 1) == 0)

    def _detect_isolation(self, binary: str) -> _ProbeKind | None:
        check_bin = shutil.which("node") or "node" if binary.startswith("./") else binary
        cached = self._isolation_cache.get(check_bin)
        if check_bin in self._isolation_cache:
            return cached
        if not self._platform.startswith("linux"):
            self._isolation_cache[check_bin] = None
            return None

        source = os.environ if self._base_env is None else self._base_env
        probe_env = build_scrubbed_env(workdir="/tmp", base_env=self._base_env)
        nobody_env = {**probe_env, "HOME": "/tmp", "TMPDIR": "/tmp"}
        base_unshare = [
            "sudo",
            "-n",
            "unshare",
            "--net",
            "--pid",
            "--mount",
            "--fork",
            "--mount-proc",
            "--",
        ]
        infra_ok = self._run_probe(
            [
                *base_unshare,
                "sh",
                "-c",
                (
                    "mount --make-rprivate / && "
                    "mount -t tmpfs -o size=1m tmpfs /mnt && "
                    "mount -o remount,bind,ro / && "
                    "setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- true"
                ),
            ],
            nobody_env,
        )
        if not infra_ok:
            logger.warning("CI runner linux_isolated_nobody mount/net/pid probe failed")
            self._isolation_cache[check_bin] = None
            return None

        mask_paths = _collect_mask_paths(source)
        ro_rebinds = _collect_ro_rebinds(mask_paths, source, check_bin)
        env_pairs = [f"{k}={v}" for k, v in sorted(nobody_env.items())]
        if ro_rebinds:
            probe_script = (
                "set -eu; umask 022; mount --make-rprivate /; "
                "mount -t tmpfs -o mode=0755,size=8m tmpfs /mnt; "
                'RO_N="$1"; shift; i=0; while [ "$i" -lt "$RO_N" ]; do '
                'rp="$1"; shift; mkdir -p "/mnt/ro_$i"; mount --bind "$rp" "/mnt/ro_$i"; '
                'mount -o remount,ro,bind "/mnt/ro_$i"; '
                'eval "RO_PATH_$i=\\$rp"; i=$((i+1)); done; '
                'M_N="$1"; shift; j=0; while [ "$j" -lt "$M_N" ]; do '
                'mp="$1"; shift; '
                'if [ -d "$mp" ]; then mount -t tmpfs -o mode=0755,size=1m tmpfs "$mp"; fi; '
                'eval "MASK_PATH_$j=\\$mp"; j=$((j+1)); done; '
                'k=0; while [ "$k" -lt "$RO_N" ]; do eval "rp=\\$RO_PATH_$k"; mkdir -p "$rp"; '
                'mount --bind "/mnt/ro_$k" "$rp"; mount -o remount,ro,bind "$rp"; '
                'k=$((k+1)); done; '
                'exec setpriv --reuid=65534 --regid=65534 '
                '--clear-groups --no-new-privs -- env -i "$@"'
            )
            bin_probe_cmd = [
                *base_unshare,
                "sh",
                "-c",
                probe_script,
                "_",
                str(len(ro_rebinds)),
                *ro_rebinds,
                str(len(mask_paths)),
                *mask_paths,
                *env_pairs,
                check_bin,
                "--version",
            ]
        else:
            bin_probe_cmd = [
                *base_unshare,
                "setpriv",
                f"--reuid={_NOBODY_UID}",
                f"--regid={_NOBODY_GID}",
                "--clear-groups",
                "--no-new-privs",
                "--",
                "env",
                "-i",
                *env_pairs,
                check_bin,
                "--version",
            ]
        bin_ok = self._run_probe(bin_probe_cmd, nobody_env)
        if not bin_ok:
            logger.warning(
                "CI runner binary %r is not executable by nobody (65534); "
                "refusing same-UID fallback",
                check_bin,
            )
            self._isolation_cache[check_bin] = None
            return None

        logger.info("CI runner enabled linux_isolated_nobody (net+pid+mount+nobody+nnp)")
        self._isolation_cache[check_bin] = "linux_isolated_nobody"
        return "linux_isolated_nobody"

    def _is_permitted(self) -> bool:
        if self._allow_host_exec:
            return True
        source = os.environ if self._base_env is None else self._base_env
        return source.get("GITHUB_ACTIONS", "").lower() == "true"

    def is_available(self) -> bool:
        return self._is_permitted()

    def _must_enforce_isolation(self) -> bool:
        source = os.environ if self._base_env is None else self._base_env
        explicit_bypass = source.get("PATCHPILOT_ALLOW_UNISOLATED_HOST", "").lower() == "true"
        if self._require_network_isolation and not explicit_bypass:
            return True
        if explicit_bypass:
            return False
        in_ci = source.get("GITHUB_ACTIONS", "").lower() == "true"
        has_sensitive = any(bool(source.get(name)) for name in _SENSITIVE_ENV_NAMES)
        return in_ci or has_sensitive

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        if not self._is_permitted():
            raise PermissionError(
                "CIRunnerSandboxProvider is restricted to GitHub Actions runners "
                "(GITHUB_ACTIONS=true) or explicit allow_host_exec=True."
            )
        for raw_path in sorted(files):
            validate_relative_path(raw_path)

        cmd = _normalize_ci_command(command, python_bin=self._python_bin)
        probe_kind = self._detect_isolation(cmd[0])
        fs_isolated = probe_kind == "linux_isolated_nobody"
        network_disabled = fs_isolated
        isolation_mode: IsolationMode = (
            "linux_isolated_nobody" if fs_isolated else "host_process"
        )
        if self._must_enforce_isolation() and not fs_isolated:
            raise PermissionError(
                "Strict filesystem+PID+network isolation (linux_isolated_nobody: "
                "fs_isolated mount namespace + UID 65534 + --no-new-privs) is required, "
                "but probes failed or target runtime is not readable by nobody. "
                "Use sandbox='docker' instead (never falls back to same-UID host FS in CI)."
            )

        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))

        started_at = self._clock()
        timed_out = False
        exit_code = 1
        stdout_raw: bytes = b""
        stderr_raw: bytes = b""
        test_report: TestReportSummary | None = None
        report_format: ReportFormat | None = None

        env_source = os.environ if self._base_env is None else self._base_env

        with (
            tempfile.TemporaryDirectory(
                prefix="patchpilot-ci-",
                ignore_cleanup_errors=True,
            ) as tmpdir,
            tempfile.TemporaryDirectory(
                prefix="patchpilot-report-",
                ignore_cleanup_errors=True,
            ) as report_dir,
        ):
            root_path = Path(tmpdir).resolve()
            report_dir_path = Path(report_dir).resolve()
            work_root = (root_path / self._rel_workdir) if self._rel_workdir else root_path
            work_root.mkdir(parents=True, exist_ok=True)
            if fs_isolated:
                os.chmod(root_path, 0o777 if not self._rel_workdir else 0o755)
                if self._rel_workdir:
                    os.chmod(work_root, 0o777)
                os.chmod(report_dir_path, 0o777)
            if self._seed_repo_dir is not None:
                _stage_seed_repo_files(
                    seed_repo_dir=self._seed_repo_dir,
                    root_path=root_path,
                    rel_workdir=self._rel_workdir,
                    files=files,
                    fs_isolated=fs_isolated,
                )
            for raw_path, content in sorted(files.items()):
                rel_path = validate_relative_path(raw_path)
                target = (work_root / rel_path).resolve()
                if not target.is_relative_to(work_root) or target == work_root:
                    raise SandboxPathError(f"Unsafe sandbox target path: {raw_path!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                if fs_isolated:
                    parent = target.parent
                    while parent != work_root:
                        os.chmod(parent, 0o777)
                        parent = parent.parent
                    os.chmod(target, 0o644)

            child_workdir = self._child_workdir if fs_isolated else str(work_root)
            mount_dst = "/mnt/ws" if self._rel_workdir else _CHILD_WORKDIR
            child_report_dir = _CHILD_REPORT_DIR if fs_isolated else str(report_dir_path)

            nonce = secrets.token_hex(12)
            fmt_hint = detect_report_format(cmd)
            ext = "json" if fmt_hint == "jest_json" else "xml"
            host_report_path = report_dir_path / f"pp-report-{nonce}.{ext}"
            child_report_path = f"{child_report_dir}/pp-report-{nonce}.{ext}"
            run_cmd, report_format = inject_report_args(cmd, child_report_path)

            extra_env: dict[str, str] = dict(env) if env else {}
            if fs_isolated:
                extra_env.setdefault("HOME", "/tmp")
                extra_env.setdefault("TMPDIR", "/tmp")
                extra_env.setdefault("XDG_CACHE_HOME", "/tmp")
                extra_env.setdefault("npm_config_cache", "/tmp/.npm")
            scrubbed_env = build_scrubbed_env(
                workdir=child_workdir,
                base_env=self._base_env,
                extra_env=extra_env or None,
            )

            if fs_isolated:
                mask_paths = _collect_mask_paths(env_source)
                ro_rebinds = _collect_ro_rebinds(mask_paths, env_source, cmd[0])
                nm_mounts = _collect_node_modules_mounts(
                    cmd[0],
                    working_dir=self._working_dir,
                    repo_root=self._repo_root,
                    child_workdir=child_workdir,
                )
                nm_args = [item for pair in nm_mounts for item in pair]
                env_pairs = [f"{k}={v}" for k, v in sorted(scrubbed_env.items())]
                exec_cmd = [
                    "sudo",
                    "-n",
                    "unshare",
                    "--net",
                    "--pid",
                    "--mount",
                    "--fork",
                    "--mount-proc",
                    "--",
                    "sh",
                    "-c",
                    _MOUNT_ISOLATION_SCRIPT,
                    "_",
                    str(root_path),
                    mount_dst,
                    child_workdir,
                    str(report_dir_path),
                    str(len(nm_mounts)),
                    *nm_args,
                    str(len(ro_rebinds)),
                    *ro_rebinds,
                    str(len(mask_paths)),
                    *mask_paths,
                    *env_pairs,
                    *run_cmd,
                ]
                popen_cwd = str(work_root)
            else:
                exec_cmd = run_cmd
                popen_cwd = str(work_root)

            proc = subprocess.Popen(
                exec_cmd,
                cwd=popen_cwd,
                env=scrubbed_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout_raw, stderr_raw = proc.communicate(timeout=effective_timeout)
                exit_code = int(proc.returncode if proc.returncode is not None else 1)
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                exit_code = 124
                partial_out = (
                    exc.stdout
                    if isinstance(exc.stdout, bytes)
                    else (exc.stdout.encode("utf-8", errors="replace") if exc.stdout else b"")
                )
                partial_err = (
                    exc.stderr
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr.encode("utf-8", errors="replace") if exc.stderr else b"")
                )
                if fs_isolated:
                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                        self._probe_runner(
                            [
                                "sudo",
                                "-n",
                                "sh",
                                "-c",
                                (
                                    'kt() { for c in $(pgrep -P "$1" 2>/dev/null); '
                                    'do kt "$c"; done; '
                                    'kill -KILL "$1" 2>/dev/null || true; }; '
                                    'kt "$1"; kill -KILL -"$1" 2>/dev/null || true'
                                ),
                                "_",
                                str(proc.pid),
                            ],
                            env=scrubbed_env,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5,
                            check=False,
                        )
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
                try:
                    stdout_raw, stderr_raw = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    stdout_raw, stderr_raw = partial_out, partial_err
                if not stdout_raw and partial_out:
                    stdout_raw = partial_out
                if not stderr_raw and partial_err:
                    stderr_raw = partial_err
                logger.warning(
                    "CI runner command timed out after %ds and was killed",
                    effective_timeout,
                )
            finally:
                if report_format is not None and not timed_out:
                    test_report = read_safe_report_file(host_report_path, report_format)
                with contextlib.suppress(OSError):
                    host_report_path.unlink(missing_ok=True)

        report_missing = bool(
            report_format is not None
            and exit_code == 0
            and not timed_out
            and test_report is None
        )
        duration = max(0.0, self._clock() - started_at)
        return ExecutionResult(
            command=cmd,
            exit_code=exit_code,
            stdout=_truncate_output(stdout_raw, self._config.max_output_bytes),
            stderr=_truncate_output(stderr_raw, self._config.max_output_bytes),
            timed_out=timed_out,
            duration_seconds=duration,
            network_disabled=network_disabled,
            fs_isolated=fs_isolated,
            isolation_mode=isolation_mode,
            test_report=test_report,
            report_missing=report_missing,
        )

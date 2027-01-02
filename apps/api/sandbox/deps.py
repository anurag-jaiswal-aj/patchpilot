from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from pydantic import BaseModel, ConfigDict

MAX_QUARANTINED_DEPS = 25
MAX_SPECIFIER_LENGTH = 128
MAX_NPM_NAME_LENGTH = 100
MAX_NPM_SPEC_LENGTH = 64
MAX_ENTRY_LENGTH = 256
MAX_REQUIREMENTS_DEPTH = 5

_NPM_PACKAGE_NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
_NPM_VERSION_SPEC_RE = re.compile(r"^[A-Za-z0-9.^~<>=*+\-\s|xX]+$")
_NPM_FORBIDDEN_SPEC_TOKENS = (
    "http://",
    "https://",
    "ftp://",
    "ssh://",
    "git+",
    "github:",
    "gitlab:",
    "bitbucket:",
    "file:",
    "link:",
    "workspace:",
    "npm:",
    "patch:",
    "portal:",
    "..",
    "/",
    "\\",
    ";",
    "&",
    "`",
    "$",
    "(",
    ")",
    "\n",
    "\r",
    "\x00",
)

_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
_ALLOWED_RAW_CHARS_RE = re.compile(r"""^[A-Za-z0-9._\-\[\],=<>!~*+()\s;:"']+$""")
_POETRY_VERSION_RE = re.compile(r"^([~^])(\d+)(?:\.(\d+))?(?:\.(\d+))?$")
_POETRY_PLAIN_SPEC_RE = re.compile(r"^[A-Za-z0-9._\-,=<>!~*\s]+$")
_OPTIONAL_DEP_GROUPS = frozenset({"test", "tests", "dev", "testing"})
_REQUIREMENT_FILES = ("requirements.txt", "requirements-dev.txt", "requirements-test.txt")
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip")
_FORBIDDEN_SUBSTRINGS = (
    "http://",
    "https://",
    "ftp://",
    "ssh://",
    "file://",
    "git+",
    "hg+",
    "svn+",
    "bzr+",
    "@",
    "..",
    "/",
    "\\",
)
_FORBIDDEN_FLAG_PREFIXES = (
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--trusted-host",
    "--config-settings",
    "--install-option",
    "-c",
    "--constraint",
    "--pre",
    "--no-binary",
    "--only-binary",
    "--hash",
    "--no-deps",
    "--use-feature",
)


class DependencyPlan(BaseModel):
    model_config = ConfigDict(frozen=True)

    packages: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    truncated: bool = False


def _normalize_workspace_path(raw_path: str) -> str | None:
    cleaned = raw_path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith("/"):
        return None
    parts = PurePosixPath(cleaned).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def _strip_inline_comment(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    return re.split(r"\s+#", stripped, maxsplit=1)[0].strip()


def _resolve_relative_include(current_file: str, raw_target: str) -> str | None:
    target = raw_target.strip().strip('"').strip("'")
    if not target or target.startswith("/") or "\\" in target:
        return None
    lowered = target.lower()
    if any(token in lowered for token in ("http://", "https://", "git+", "file://", "ssh://")):
        return None
    base_parent = PurePosixPath(current_file).parent
    joined = (base_parent / target).as_posix()
    return _normalize_workspace_path(joined)


def _extract_include_target(line: str) -> str | None:
    if line == "-r" or line == "--requirement":
        return ""
    if line.startswith("-r "):
        return line[3:].strip()
    if line.startswith("-r") and len(line) > 2 and not line[2].isalnum():
        return line[2:].strip()
    if line.startswith("--requirement="):
        return line.split("=", 1)[1].strip()
    if line.startswith("--requirement "):
        return line[len("--requirement ") :].strip()
    return None


def _convert_poetry_constraint(name: str, raw_constraint: str) -> str | None:
    constraint = raw_constraint.strip()
    if not constraint:
        return None
    lowered = constraint.lower()
    if any(token in lowered for token in _FORBIDDEN_SUBSTRINGS):
        return None
    if constraint == "*":
        return name
    match = _POETRY_VERSION_RE.match(constraint)
    if match:
        op, major_s, minor_s, patch_s = match.groups()
        major = int(major_s)
        minor = int(minor_s) if minor_s is not None else None
        patch = int(patch_s) if patch_s is not None else None
        if op == "^":
            if major > 0:
                upper = f"{major + 1}.0.0" if patch is not None else (
                    f"{major + 1}.0" if minor is not None else f"{major + 1}"
                )
            elif minor is not None and minor > 0:
                upper = f"0.{minor + 1}.0" if patch is not None else f"0.{minor + 1}"
            elif patch is not None:
                upper = f"0.0.{patch + 1}"
            else:
                upper = "1"
            return f"{name}>={constraint[1:]},<{upper}"
        # Tilde constraint (~)
        if patch is not None and minor is not None:
            return f"{name}>={constraint[1:]},<{major}.{minor + 1}.0"
        if minor is not None:
            return f"{name}>={constraint[1:]},<{major}.{minor + 1}"
        return f"{name}>={constraint[1:]},<{major + 1}"
    if not _POETRY_PLAIN_SPEC_RE.match(constraint):
        return None
    if constraint[0].isdigit():
        return f"{name}=={constraint}"
    return f"{name}{constraint}"


def _short_entry(entry: str) -> str:
    compact = " ".join(entry.split())
    if len(compact) <= 96:
        return compact
    return compact[:93] + "..."


def _validate_requirement_entry(raw_entry: str) -> tuple[str | None, str | None, str | None]:
    """Return (canonical_name, normalized_spec, skip_reason)."""
    entry = raw_entry.strip()
    if not entry:
        return None, None, None
    if len(entry) > MAX_ENTRY_LENGTH:
        return None, None, f"{_short_entry(entry)} (entry too long)"

    lowered = entry.lower()
    if entry.startswith("-"):
        return None, None, f"{_short_entry(entry)} (pip flag forbidden)"
    for prefix in _FORBIDDEN_FLAG_PREFIXES:
        if (
            lowered == prefix
            or lowered.startswith(f"{prefix} ")
            or lowered.startswith(f"{prefix}=")
        ):
            return None, None, f"{_short_entry(entry)} (pip flag forbidden)"

    if entry.startswith("."):
        return None, None, f"{_short_entry(entry)} (local path forbidden)"
    if lowered.endswith(_ARCHIVE_SUFFIXES):
        return None, None, f"{_short_entry(entry)} (archive path forbidden)"
    for token in _FORBIDDEN_SUBSTRINGS:
        if token in lowered:
            return None, None, f"{_short_entry(entry)} (unsafe token '{token}')"

    if not _ALLOWED_RAW_CHARS_RE.match(entry):
        return None, None, f"{_short_entry(entry)} (disallowed characters)"

    try:
        req = Requirement(entry)
    except InvalidRequirement:
        return None, None, f"{_short_entry(entry)} (invalid requirement)"

    if req.url is not None:
        return None, None, f"{_short_entry(entry)} (direct URL forbidden)"
    if not _PACKAGE_NAME_RE.match(req.name):
        return None, None, f"{_short_entry(entry)} (invalid package name)"
    for extra in req.extras:
        if not _PACKAGE_NAME_RE.match(extra):
            return None, None, f"{_short_entry(entry)} (invalid extra name)"
    raw_spec_part = entry[len(req.name) :].split(";", 1)[0].strip()
    if len(raw_spec_part) > MAX_SPECIFIER_LENGTH or len(str(req.specifier)) > MAX_SPECIFIER_LENGTH:
        return None, None, f"{_short_entry(entry)} (specifier too long)"

    canonical = str(canonicalize_name(req.name))
    return canonical, str(req), None


def _parse_pyproject_toml(content: str) -> tuple[list[str], list[str]]:
    entries: list[str] = []
    skipped: list[str] = []
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        skipped.append("pyproject.toml (invalid TOML)")
        return entries, skipped

    project = data.get("project")
    if isinstance(project, Mapping):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            for item in deps:
                if isinstance(item, str):
                    entries.append(item)
                else:
                    skipped.append(f"pyproject.toml dependency {type(item).__name__} (non-string)")
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, Mapping):
            for group_name, group_items in opt_deps.items():
                if (
                    not isinstance(group_name, str)
                    or group_name.lower() not in _OPTIONAL_DEP_GROUPS
                ):
                    continue
                if isinstance(group_items, list):
                    for item in group_items:
                        if isinstance(item, str):
                            entries.append(item)

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, Mapping) else None
    if isinstance(poetry, Mapping):
        poetry_groups: list[object] = [poetry.get("dependencies")]
        group_table = poetry.get("group")
        if isinstance(group_table, Mapping):
            dev_group = group_table.get("dev")
            if isinstance(dev_group, Mapping):
                poetry_groups.append(dev_group.get("dependencies"))
        for table in poetry_groups:
            if not isinstance(table, Mapping):
                continue
            for pkg_name, constraint in table.items():
                if not isinstance(pkg_name, str):
                    continue
                if str(canonicalize_name(pkg_name)) == "python":
                    continue
                if not isinstance(constraint, str):
                    continue
                converted = _convert_poetry_constraint(pkg_name, constraint)
                if converted is None:
                    skipped.append(
                        f"{pkg_name}={_short_entry(constraint)} (unsupported poetry spec)"
                    )
                    continue
                entries.append(converted)

    return entries, skipped


def _collect_requirements_file(
    path: str,
    file_index: Mapping[str, str],
    *,
    visited: set[str],
    depth: int,
    entries: list[str],
    skipped: list[str],
    sources: list[str],
) -> None:
    if path in visited:
        skipped.append(f"-r {path} (cycle)")
        return
    if depth > MAX_REQUIREMENTS_DEPTH:
        skipped.append(f"-r {path} (include depth exceeded)")
        return
    content = file_index.get(path)
    if content is None:
        return
    visited.add(path)
    sources.append(path)

    for raw_line in content.splitlines():
        line = _strip_inline_comment(raw_line)
        if not line:
            continue
        include_target = _extract_include_target(line)
        if include_target is not None:
            resolved = _resolve_relative_include(path, include_target)
            if resolved is None or resolved not in file_index:
                skipped.append(f"{_short_entry(line)} (unsafe or missing include)")
                continue
            _collect_requirements_file(
                resolved,
                file_index,
                visited=visited,
                depth=depth + 1,
                entries=entries,
                skipped=skipped,
                sources=sources,
            )
            continue
        entries.append(line)


_IGNORED_MANIFEST_DIRS = frozenset({".git", ".venv", "venv", "env", "node_modules"})
_MAX_MANIFEST_PART_COUNT = 3  # root + depth <= 2 subdirs (e.g. apps/api/pyproject.toml)
_NODE_CI_RUNNER_DEPS = frozenset(
    {
        "@cloudflare/vitest-pool-workers",
        "@cloudflare/vitest-plugin",
        "workerd",
        "better-sqlite3",
        "sharp",
        "prisma",
        "canvas",
        "bcrypt",
    }
)


def _is_nested_python_manifest(norm_path: str) -> bool:
    parts = PurePosixPath(norm_path).parts
    if not (2 <= len(parts) <= _MAX_MANIFEST_PART_COUNT):
        return False
    if any(part in _IGNORED_MANIFEST_DIRS for part in parts[:-1]):
        return False
    name = parts[-1]
    if name == "pyproject.toml":
        return True
    return name.startswith("requirements") and name.endswith(".txt")


def _collect_nested_manifest_paths(file_index: Mapping[str, str]) -> tuple[list[str], list[str]]:
    pyprojects: list[str] = []
    req_files: list[str] = []
    for path in sorted(file_index):
        if not _is_nested_python_manifest(path):
            continue
        if path.endswith("/pyproject.toml"):
            pyprojects.append(path)
        else:
            req_files.append(path)
    return pyprojects, req_files


def extract_dependency_plan(workspace_files: Mapping[str, str]) -> DependencyPlan:
    """Parse Python dependencies purely statically from in-memory workspace files."""
    file_index: dict[str, str] = {}
    for raw_path, content in workspace_files.items():
        normalized = _normalize_workspace_path(raw_path)
        if normalized is not None:
            file_index[normalized] = content

    raw_entries: list[str] = []
    skipped: list[str] = []
    sources: list[str] = []
    nested_pyprojects, nested_reqs = _collect_nested_manifest_paths(file_index)

    pyproject_content = file_index.get("pyproject.toml")
    if pyproject_content is not None:
        sources.append("pyproject.toml")
        pyproject_entries, pyproject_skipped = _parse_pyproject_toml(pyproject_content)
        raw_entries.extend(pyproject_entries)
        skipped.extend(pyproject_skipped)

    visited_reqs: set[str] = set()
    for req_file in _REQUIREMENT_FILES:
        if req_file in file_index and req_file not in visited_reqs:
            _collect_requirements_file(
                req_file,
                file_index,
                visited=visited_reqs,
                depth=0,
                entries=raw_entries,
                skipped=skipped,
                sources=sources,
            )

    for nested_pyproject in nested_pyprojects:
        sources.append(nested_pyproject)
        pyproject_entries, pyproject_skipped = _parse_pyproject_toml(file_index[nested_pyproject])
        raw_entries.extend(pyproject_entries)
        skipped.extend(pyproject_skipped)

    for nested_req in nested_reqs:
        if nested_req not in visited_reqs:
            _collect_requirements_file(
                nested_req,
                file_index,
                visited=visited_reqs,
                depth=0,
                entries=raw_entries,
                skipped=skipped,
                sources=sources,
            )

    packages: list[str] = []
    seen_canonical: set[str] = set()
    truncated = False

    for entry in raw_entries:
        canonical, normalized_spec, skip_reason = _validate_requirement_entry(entry)
        if skip_reason is not None:
            skipped.append(skip_reason)
            continue
        if canonical is None or normalized_spec is None:
            continue
        if canonical == "pytest" or canonical in seen_canonical:
            continue
        seen_canonical.add(canonical)
        if len(packages) >= MAX_QUARANTINED_DEPS:
            truncated = True
            skipped.append(f"{_short_entry(normalized_spec)} (limit {MAX_QUARANTINED_DEPS})")
            continue
        packages.append(normalized_spec)

    return DependencyPlan(
        packages=tuple(packages),
        skipped=tuple(skipped),
        sources=tuple(sources),
        truncated=truncated,
    )


def _validate_npm_entry(name: object, version: object) -> tuple[str | None, str | None, str | None]:
    if not isinstance(name, str) or not isinstance(version, str):
        return None, None, f"{name!r} (non-string npm dependency)"
    pkg_name = name.strip()
    spec = version.strip()
    if not pkg_name or len(pkg_name) > MAX_NPM_NAME_LENGTH or ".." in pkg_name:
        return None, None, f"{_short_entry(pkg_name)} (invalid npm package name)"
    if pkg_name != pkg_name.lower() or not _NPM_PACKAGE_NAME_RE.match(pkg_name):
        return None, None, f"{_short_entry(pkg_name)} (invalid npm package name)"
    if not spec or len(spec) > MAX_NPM_SPEC_LENGTH:
        return None, None, f"{_short_entry(pkg_name)}@{_short_entry(spec)} (invalid version length)"
    lowered_spec = spec.lower()
    for token in _NPM_FORBIDDEN_SPEC_TOKENS:
        if token in lowered_spec:
            return (
                None,
                None,
                f"{_short_entry(pkg_name)}@{_short_entry(spec)} (unsafe token '{token}')",
            )
    if not _NPM_VERSION_SPEC_RE.match(spec):
        return (
            None,
            None,
            f"{_short_entry(pkg_name)}@{_short_entry(spec)} (disallowed version characters)",
        )
    return pkg_name, spec, None


_NON_TEST_DEV_EXACT = frozenset(
    {
        "eslint",
        "prettier",
        "oxlint",
        "oxlint-tsgolint",
        "oxfmt",
        "changelogen",
        "automd",
        "unbuild",
        "tsup",
        "size-limit",
        "editorconfig-checker",
        "husky",
        "lint-staged",
        "typedoc",
        "publint",
        "bumpp",
        "np",
        "release-it",
        "semantic-release",
        "c8",
        "nyc",
        "stylelint",
        "commitlint",
        "knip",
        "rimraf",
    }
)
_NON_TEST_DEV_PREFIXES = (
    "eslint-",
    "@eslint/",
    "@typescript-eslint/",
    "prettier-",
    "@prettier/",
    "@size-limit/",
    "@changesets/",
    "@commitlint/",
    "@vitest/coverage-",
    "@vitest/ui",
    "@logux/oxc-",
)


def _is_non_test_dev_dep(pkg_name: str) -> bool:
    if pkg_name in _NON_TEST_DEV_EXACT:
        return True
    return any(pkg_name.startswith(prefix) for prefix in _NON_TEST_DEV_PREFIXES)


def extract_node_dependency_plan(
    workspace_files: Mapping[str, str],
    *,
    command: Sequence[str] | None = None,
) -> DependencyPlan:
    """Parse npm dependencies purely statically from in-memory package.json."""
    pkg_json_raw: str | None = None
    for raw_path, content in workspace_files.items():
        if _normalize_workspace_path(raw_path) == "package.json":
            pkg_json_raw = content
            break

    cmd_text = " ".join(tok.lower() for tok in (command or ()))
    is_node_builtin_test = (
        command is not None
        and len(command) >= 2
        and command[0] == "node"
        and "--test" in command[1:]
    )
    wants_jest = "jest" in cmd_text and "vitest" not in cmd_text
    default_runner = "jest" if wants_jest else "vitest"

    if pkg_json_raw is None:
        if is_node_builtin_test:
            return DependencyPlan(packages=(), skipped=(), sources=(), truncated=False)
        return DependencyPlan(packages=(default_runner,), skipped=(), sources=(), truncated=False)

    try:
        parsed = json.loads(pkg_json_raw)
    except (json.JSONDecodeError, TypeError):
        return DependencyPlan(
            packages=() if is_node_builtin_test else (default_runner,),
            skipped=("package.json (invalid JSON)",),
            sources=("package.json",),
            truncated=False,
        )

    if not isinstance(parsed, Mapping):
        return DependencyPlan(
            packages=() if is_node_builtin_test else (default_runner,),
            skipped=("package.json (root must be an object)",),
            sources=("package.json",),
            truncated=False,
        )

    raw_pairs: list[tuple[str, object, object]] = []
    for section in ("dependencies", "devDependencies"):
        table = parsed.get(section)
        if isinstance(table, Mapping):
            raw_pairs.extend((section, k, v) for k, v in table.items())

    packages: list[str] = []
    seen_names: set[str] = set()
    skipped: list[str] = []
    truncated = False

    for section, raw_name, raw_spec in raw_pairs:
        pkg_name, spec, skip_reason = _validate_npm_entry(raw_name, raw_spec)
        if skip_reason is not None:
            skipped.append(skip_reason)
            continue
        if pkg_name is None or spec is None or pkg_name in seen_names:
            continue
        if section == "devDependencies" and _is_non_test_dev_dep(pkg_name):
            continue
        seen_names.add(pkg_name)
        if len(packages) >= MAX_QUARANTINED_DEPS:
            truncated = True
            skipped.append(f"{_short_entry(f'{pkg_name}@{spec}')} (limit {MAX_QUARANTINED_DEPS})")
            continue
        packages.append(f"{pkg_name}@{spec}")

    has_runner = "vitest" in seen_names or "jest" in seen_names
    if not has_runner and not is_node_builtin_test:
        if len(packages) < MAX_QUARANTINED_DEPS:
            packages.append(default_runner)
        else:
            truncated = True
            skipped.append(f"{default_runner} (limit {MAX_QUARANTINED_DEPS})")

    return DependencyPlan(
        packages=tuple(packages),
        skipped=tuple(skipped),
        sources=("package.json",),
        truncated=truncated,
    )


_KNOWN_NATIVE_ADDONS = (
    "better-sqlite3",
    "sharp",
    "prisma",
    "canvas",
    "bcrypt",
    "sqlite3",
    "re2",
)
_NATIVE_ERROR_SIGNALS = (
    "err_dlopen_failed",
    "could not locate the bindings file",
    "node-gyp",
    "prebuild-install",
    ".node",
    "libvips",
)


def detect_native_addon_failure(output: str) -> str | None:
    """Return an actionable warning when --ignore-scripts prevented a native addon build."""
    if not output:
        return None
    lower = output.lower()
    matched_addon = next((pkg for pkg in _KNOWN_NATIVE_ADDONS if pkg in lower), None)
    has_signal = any(sig in lower for sig in _NATIVE_ERROR_SIGNALS)
    if matched_addon and (
        has_signal
        or "cannot find module" in lower
        or "failed to load" in lower
        or "bindings" in lower
    ):
        return (
            f"Native addon '{matched_addon}' appears missing its compiled binding because "
            "npm lifecycle scripts are disabled (--ignore-scripts) for sandbox safety."
        )
    if "err_dlopen_failed" in lower or "could not locate the bindings file" in lower:
        return (
            "A native Node addon failed to load because npm lifecycle scripts are disabled "
            "(--ignore-scripts) for sandbox safety."
        )
    return None


def requires_ci_runner_for_node(
    workspace_files: Mapping[str, str],
    *,
    repo_root: Path | None = None,
) -> bool:
    """Return True when a Node workspace needs pre-installed runner node_modules (pnpm/native)."""
    if repo_root is not None and (repo_root / "pnpm-lock.yaml").is_file():
        return True

    for raw_path, content in workspace_files.items():
        normalized = _normalize_workspace_path(raw_path)
        if normalized is None:
            continue
        parts = PurePosixPath(normalized).parts
        if len(parts) > _MAX_MANIFEST_PART_COUNT or any(
            part in _IGNORED_MANIFEST_DIRS for part in parts[:-1]
        ):
            continue
        name = parts[-1]
        if name == "pnpm-lock.yaml":
            return True
        if name != "package.json":
            continue
        try:
            parsed = json.loads(content)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(parsed, Mapping):
            continue
        for section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            table = parsed.get(section)
            if not isinstance(table, Mapping):
                continue
            for pkg_name in table:
                if isinstance(pkg_name, str) and pkg_name.strip().lower() in _NODE_CI_RUNNER_DEPS:
                    return True
    return False


def build_synthetic_package_json(plan: DependencyPlan) -> str:
    """Build a script-free synthetic package.json for Phase 1 quarantined npm install."""
    dev_deps: dict[str, str] = {}
    for entry in plan.packages:
        if "@" in entry[1:]:
            name, spec = entry.rsplit("@", 1)
            dev_deps[name] = spec
        else:
            dev_deps[entry] = "latest"
    return json.dumps(
        {
            "name": "patchpilot-quarantine",
            "private": True,
            "devDependencies": dev_deps,
        },
        indent=2,
    ) + "\n"

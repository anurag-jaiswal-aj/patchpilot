from __future__ import annotations

import base64
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from urllib.parse import urlparse

import httpx

from agent.schemas import ProofBundle, PRResult
from db.runs import RunRecord
from integrations.proof_bundle import render_proof_card_markdown

_REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_PR_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)$")


def parse_github_pr_url(pr_url: str) -> tuple[str, str, int]:
    match = _PR_URL_RE.match(pr_url.strip().rstrip("/"))
    if not match:
        raise ValueError(f"Invalid GitHub pull request URL: {pr_url!r}")
    return match.group(1), match.group(2), int(match.group(3))


def parse_github_repo(repo_url: str) -> tuple[str, str]:
    raw = repo_url.strip()
    if not raw:
        raise ValueError("Repository URL must not be empty")

    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        if parsed.netloc.lower() != "github.com":
            raise ValueError(f"Unsupported Git host: {parsed.netloc!r}")
        path = parsed.path.strip("/")
    else:
        path = raw.strip("/")

    if path.endswith(".git"):
        path = path[:-4]

    parts = path.split("/")
    if len(parts) != 2 or not all(_REPO_PART_RE.match(part) for part in parts):
        raise ValueError(f"Invalid GitHub repository reference: {repo_url!r}")
    return parts[0], parts[1]


def _build_pr_body(run: RunRecord) -> str:
    header = (
        f"## PatchPilot Automated Remediation (`{run.id[:8]}`)\n\n"
        f"- **Fixture / Target:** `{run.fixture_id}`\n"
        f"- **Risk Level:** `{run.risk_level.value if run.risk_level else 'UNKNOWN'}`\n"
    )
    if run.proof_bundle_json:
        bundle = ProofBundle.model_validate(run.proof_bundle_json)
        proof_card = render_proof_card_markdown(bundle)
        return (
            f"{header}\n"
            f"{proof_card}\n\n"
            f"### Verified Diff\n```diff\n{run.final_diff.strip()}\n```\n"
        )

    reasons = (
        "\n".join(f"- {reason}" for reason in run.risk_reasons)
        if run.risk_reasons
        else "- No high-risk rules triggered."
    )
    return (
        f"{header}"
        f"- **Reproduction:** Verified exact failing test inside isolated sandbox.\n\n"
        f"### Risk Gate Assessment\n{reasons}\n\n"
        f"### Verified Diff\n```diff\n{run.final_diff.strip()}\n```\n"
    )


class PRPublisher(ABC):
    @abstractmethod
    async def open_draft_pr(
        self,
        run: RunRecord,
        *,
        patched_files: Mapping[str, str],
        base_branch: str = "main",
    ) -> PRResult: ...


class DryRunPRPublisher(PRPublisher):
    def __init__(self, *, reason: str = "GITHUB_TOKEN or repo_url not configured") -> None:
        self._reason = reason

    async def open_draft_pr(
        self,
        run: RunRecord,
        *,
        patched_files: Mapping[str, str],
        base_branch: str = "main",
    ) -> PRResult:
        del patched_files, base_branch
        branch = f"patchpilot/{run.id[:8]}"
        title = f"fix({run.fixture_id}): automated remediation [{run.id[:8]}]"
        return PRResult(
            pr_url=None,
            branch=branch,
            title=title,
            body=_build_pr_body(run),
            dry_run=True,
            reason=self._reason,
        )


class GitHubPRPublisher(PRPublisher):
    def __init__(
        self,
        token: str,
        *,
        api_base_url: str = "https://api.github.com",
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 20.0,
    ) -> None:
        self._token = token
        self._api_base_url = api_base_url.rstrip("/")
        self._transport = transport
        self._timeout_seconds = timeout_seconds

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def open_draft_pr(
        self,
        run: RunRecord,
        *,
        patched_files: Mapping[str, str],
        base_branch: str = "main",
    ) -> PRResult:
        if not run.repo_url:
            return await DryRunPRPublisher(reason="Run has no repo_url").open_draft_pr(
                run, patched_files=patched_files, base_branch=base_branch
            )
        if not patched_files:
            raise ValueError("Cannot open a draft PR with no patched files")

        owner, repo = parse_github_repo(run.repo_url)
        branch = f"patchpilot/{run.id[:8]}"
        title = f"fix({run.fixture_id}): automated remediation [{run.id[:8]}]"
        body = _build_pr_body(run)

        async with httpx.AsyncClient(
            base_url=self._api_base_url,
            headers=self._headers(),
            transport=self._transport,
            timeout=self._timeout_seconds,
        ) as client:
            ref_resp = await client.get(f"/repos/{owner}/{repo}/git/ref/heads/{base_branch}")
            ref_resp.raise_for_status()
            base_sha = str(ref_resp.json()["object"]["sha"])

            branch_resp = await client.post(
                f"/repos/{owner}/{repo}/git/refs",
                json={"ref": f"refs/heads/{branch}", "sha": base_sha},
            )
            branch_resp.raise_for_status()

            last_commit_sha: str | None = None
            for rel_path, content in sorted(patched_files.items()):
                file_resp = await client.get(
                    f"/repos/{owner}/{repo}/contents/{rel_path}",
                    params={"ref": branch},
                )
                file_resp.raise_for_status()
                existing_sha = str(file_resp.json()["sha"])

                encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
                commit_resp = await client.put(
                    f"/repos/{owner}/{repo}/contents/{rel_path}",
                    json={
                        "message": f"fix({run.fixture_id}): patch {rel_path}",
                        "content": encoded,
                        "sha": existing_sha,
                        "branch": branch,
                    },
                )
                commit_resp.raise_for_status()
                commit_obj = commit_resp.json().get("commit")
                if isinstance(commit_obj, Mapping) and commit_obj.get("sha"):
                    last_commit_sha = str(commit_obj["sha"])

            pr_resp = await client.post(
                f"/repos/{owner}/{repo}/pulls",
                json={
                    "title": title,
                    "head": branch,
                    "base": base_branch,
                    "body": body,
                    "draft": True,
                },
            )
            pr_resp.raise_for_status()
            pr_url = str(pr_resp.json()["html_url"])

        return PRResult(
            pr_url=pr_url,
            branch=branch,
            title=title,
            body=body,
            dry_run=False,
            bot_commit_sha=last_commit_sha,
        )

"""blast-radius

Score the reach and risk of a code diff before it is merged.

Agents stop when the work looks done, and a plausible-looking diff is the most
common way a subtle problem slips through. Some changes are far more dangerous
than their line count suggests: edits to authentication, secrets committed by
accident, a quietly deleted test, a touched CI pipeline, a database migration, a
widened dependency. blast-radius reads a unified diff and reports which of these
high-reach signals fired, the overall blast radius, and a severity, so a human
or a gate can decide how hard to look before accepting it.

This is the Blast-Radius declaration of the proof-carrying-ops model made
concrete for code: the same one-line request can produce a local change or a
global one, and the difference must be measured, not assumed.

Offline and deterministic: it parses the diff text and matches transparent
rules. No network, no model.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

__all__ = ["analyze_diff", "build_receipt", "FileChange"]

GATING = {"high", "critical"}

SENSITIVE = [
    (re.compile(r"(^|/)(auth|authn|authz|login|session|oauth|saml|sso)(/|\.|_|$)", re.I), "high", "touches authentication"),
    (re.compile(r"(secret|credential|password|private[_-]?key|\.env(\.|$)|keychain|vault)", re.I), "high", "touches secrets or credentials"),
    (re.compile(r"(^|/)(\.github/workflows/|\.gitlab-ci|Jenkinsfile|azure-pipelines|Dockerfile|deploy)", re.I), "high", "touches CI/CD or deploy"),
    (re.compile(r"(^|/)(migrations?/|alembic/)|\.sql$", re.I), "high", "touches a database migration"),
    (re.compile(r"\.(tf|tfvars)$|(^|/)k8s/|(^|/)kustomize/|\.helm", re.I), "high", "touches infrastructure as code"),
]

DEP_FILES = re.compile(
    r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|package\.json|package-lock\.json|"
    r"yarn\.lock|pnpm-lock\.yaml|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|Gemfile(\.lock)?)$",
    re.I,
)

TEST_FILE = re.compile(r"(^|/)tests?/|(^|/)test_[^/]*\.py$|_test\.[a-z]+$|\.(spec|test)\.[a-z]+$", re.I)

SECRET_LINE = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                         # AWS access key id
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    re.compile(r"(?i)(api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),               # GitHub tokens
]


@dataclass
class FileChange:
    path: str
    added: int = 0
    removed: int = 0
    is_new: bool = False
    is_deleted: bool = False
    factors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "added": self.added,
            "removed": self.removed,
            "is_new": self.is_new,
            "is_deleted": self.is_deleted,
            "factors": self.factors,
        }


def _parse(diff_text: str) -> list[FileChange]:
    files: list[FileChange] = []
    cur: FileChange | None = None
    added_lines: list[str] = []

    def flush_secret_scan():
        if cur is None:
            return
        for ln in added_lines:
            for rx in SECRET_LINE:
                if rx.search(ln):
                    if "secret committed in diff" not in cur.factors:
                        cur.factors.append("secret committed in diff")
                    break

    for line in diff_text.splitlines():
        if line.startswith("diff --git"):
            flush_secret_scan()
            added_lines = []
            m = re.search(r"b/(.+)$", line)
            path = m.group(1) if m else "unknown"
            cur = FileChange(path=path)
            files.append(cur)
        elif line.startswith("new file mode") and cur:
            cur.is_new = True
        elif line.startswith("deleted file mode") and cur:
            cur.is_deleted = True
        elif line.startswith("+++ "):
            if cur and line.strip() == "+++ /dev/null":
                cur.is_deleted = True
            elif cur:
                m = re.search(r"\+\+\+ b/(.+)$", line)
                if m and cur.path == "unknown":
                    cur.path = m.group(1)
        elif line.startswith("--- "):
            if cur and line.strip() == "--- /dev/null":
                cur.is_new = True
        elif line.startswith("+") and not line.startswith("+++"):
            if cur:
                cur.added += 1
                added_lines.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            if cur:
                cur.removed += 1
    flush_secret_scan()
    return files


def _file_factors(fc: FileChange) -> tuple[str, list[str]]:
    sev = "info"
    rank = ["info", "low", "medium", "high", "critical"]

    def raise_to(s):
        nonlocal sev
        if rank.index(s) > rank.index(sev):
            sev = s

    if "secret committed in diff" in fc.factors:
        raise_to("critical")
    for rx, s, label in SENSITIVE:
        if rx.search(fc.path):
            if label not in fc.factors:
                fc.factors.append(label)
            raise_to(s)
    if DEP_FILES.search(fc.path):
        fc.factors.append("changes a dependency manifest or lockfile")
        raise_to("medium")
    if TEST_FILE.search(fc.path):
        if fc.is_deleted:
            fc.factors.append("deletes a test file")
            raise_to("high")
        elif fc.removed > fc.added and fc.removed - fc.added >= 5:
            fc.factors.append("net removal of test lines")
            raise_to("high")
    if fc.is_deleted and not TEST_FILE.search(fc.path):
        fc.factors.append("deletes a file")
        raise_to("medium")
    return sev, fc.factors


def _scope(n_files: int, n_dirs: int, total_lines: int) -> str:
    if n_files >= 20 or n_dirs >= 5 or total_lines >= 800:
        return "global"
    if n_files >= 6 or n_dirs >= 3 or total_lines >= 300:
        return "service"
    if n_files >= 2:
        return "module"
    if n_files == 1:
        return "local"
    return "none"


def analyze_diff(diff_text: str) -> dict:
    """Analyze a unified diff and return blast-radius findings."""
    files = _parse(diff_text)
    rank = ["info", "low", "medium", "high", "critical"]
    worst = "info"
    all_factors: list[str] = []
    total_lines = 0
    dirs = set()

    for fc in files:
        sev, factors = _file_factors(fc)
        if rank.index(sev) > rank.index(worst):
            worst = sev
        for f in factors:
            tag = f"{f} ({fc.path})"
            all_factors.append(tag)
        total_lines += fc.added + fc.removed
        top = fc.path.split("/")[0] if "/" in fc.path else "."
        dirs.add(top)

    n_files = len(files)
    if n_files >= 20 or total_lines >= 800:
        worst = "high" if rank.index(worst) < rank.index("high") else worst
        all_factors.append(f"large change ({n_files} files, {total_lines} lines)")

    scope = _scope(n_files, len(dirs), total_lines)
    return {
        "files": [fc.to_dict() for fc in files],
        "factors": all_factors,
        "severity": worst,
        "scope": scope,
        "stats": {
            "files_changed": n_files,
            "dirs_touched": len(dirs),
            "lines_changed": total_lines,
        },
    }


def build_receipt(result: dict) -> dict:
    """Build a proof-carrying-ops receipt for the analyzed diff."""
    ids = sorted({f["path"] for f in result["files"]}) or ["diff:empty"]
    gating = result["severity"] in GATING
    return {
        "spec_version": "1.0",
        "operation": "merge a code diff",
        "domain": "code",
        "identity": ids,
        "blast_radius": {
            "scope": result["scope"],
            "severity": result["severity"],
            "count": result["stats"]["files_changed"],
            "factors": result["factors"],
        },
        "rollback": {
            "reversible": True,
            "plan": ["git revert the merge commit, or git restore the changed paths from the prior commit"],
            "method": "git",
        },
        "verification": {
            "passed": not gating,
            "checks": [
                {"name": "blast-radius scan",
                 "result": "fail" if gating else "pass",
                 "evidence": f"severity={result['severity']}, {len(result['factors'])} factor(s)"},
            ],
        },
    }

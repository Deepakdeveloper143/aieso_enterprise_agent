from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

# ----------------------------------------------------------------------
# Repository URL acquisition.
#
# The URL is untrusted input, and cloning is the whole attack surface. Two
# controls carry the security of this feature:
#
#   1. **A strict host allowlist.** Only github.com, gitlab.com, and
#      bitbucket.org may be cloned, over https, with no credentials embedded in
#      the URL. This is the SSRF control: an attacker cannot point the scanner
#      at localhost, 127.0.0.1, ::1, a private IP, or an internal hostname,
#      because the host must literally be one of three public providers. No
#      live DNS resolution is trusted — a name that is not on the allowlist is
#      rejected before anything reaches the network.
#
#   2. **A neutered git clone.** Argument arrays (never a shell string), hooks
#      disabled, submodules refused, the file:// protocol refused, credential
#      prompts turned off, a wall-clock timeout, and the system/user gitconfig
#      ignored. Nothing in the repository is executed — it is checked out and
#      read by the DevSecOps scanners, then deleted.
# ----------------------------------------------------------------------

ALLOWED_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org"})

# Wall-clock cap on a single clone. A repository that never finishes cloning
# cannot tie the worker up indefinitely.
CLONE_TIMEOUT_SECONDS = 120
# Checked-out workspace caps — the repository DoS controls.
MAX_WORKSPACE_BYTES = 250 * 1024 * 1024
MAX_FILES = 40_000
MAX_SINGLE_FILE_BYTES = 50 * 1024 * 1024

# A ref is a branch, tag, or commit. Kept to a conservative character set; the
# clone uses an argument array so this cannot inject a command, but a leading
# dash could still be read as a git flag, and ".." could escape a ref path.
_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


class RepositoryUrlError(ValueError):
    """The repository URL or ref is invalid or disallowed. Surfaced as 422."""


@dataclass
class RepositoryTarget:
    clone_url: str  # normalized https .git URL actually passed to git
    host: str
    owner: str
    name: str


@dataclass
class CloneResult:
    file_count: int
    total_bytes: int


def validate_ref(ref: str | None) -> str | None:
    """A branch/tag/commit, or None. Rejects anything that could be a flag."""
    if ref is None:
        return None
    ref = ref.strip()
    if ref == "":
        return None
    if ".." in ref or not _REF_RE.match(ref):
        raise RepositoryUrlError("Branch/ref contains unsupported characters.")
    return ref


def validate_repository_url(raw: str) -> RepositoryTarget:
    """
    Validate and normalize a repository URL, or raise RepositoryUrlError.

    The returned `clone_url` is rebuilt from the parsed parts — the scanner
    never passes the caller's raw string to git, so a crafted query or fragment
    cannot ride along.
    """
    if not raw or not raw.strip():
        raise RepositoryUrlError("A repository URL is required.")

    parsed = urlparse(raw.strip())

    if parsed.scheme != "https":
        raise RepositoryUrlError("Only https:// repository URLs are supported.")
    # Credentials in the URL are refused outright — they would be logged and
    # would also let "https://github.com@127.0.0.1/…" masquerade as allowed.
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise RepositoryUrlError("Credentials must not be embedded in the repository URL.")

    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise RepositoryUrlError(
            "Unsupported provider. Allowed: " + ", ".join(sorted(ALLOWED_HOSTS)) + "."
        )
    if parsed.port not in (None, 443):
        raise RepositoryUrlError("Non-standard ports are not allowed.")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise RepositoryUrlError(
            "URL must be https://<provider>/<owner>/<repository>."
        )
    owner, name = parts[0], parts[1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    if not re.match(r"^[A-Za-z0-9._-]{1,100}$", owner) or not re.match(
        r"^[A-Za-z0-9._-]{1,100}$", name
    ):
        raise RepositoryUrlError("Owner and repository name have an unsupported format.")

    clone_url = f"https://{host}/{owner}/{name}.git"
    return RepositoryTarget(clone_url=clone_url, host=host, owner=owner, name=name)


def _sanitize_git_error(stderr: str) -> str:
    """Map git's stderr to a safe, useful message without leaking internals."""
    low = (stderr or "").lower()
    if "authentication" in low or "could not read username" in low or "terminal prompts disabled" in low:
        return (
            "The repository is private or requires authentication. Private "
            "repositories require repository integration credentials, which are "
            "not configured."
        )
    if "not found" in low or "repository not found" in low or "does not exist" in low:
        return "Repository not found. Check the URL and that it is public."
    if "remote branch" in low or "not found in upstream" in low or "invalid refspec" in low:
        return "The requested branch/ref was not found in the repository."
    return "Cloning the repository failed."


def clone_repository(target: RepositoryTarget, ref: str | None, dest: Path) -> CloneResult:
    """
    Clone `target` into `dest` (which must be empty), safely, and return its
    size. Raises RepositoryUrlError on any failure — never leaks a traceback.

    The clone executes nothing from the repository and never prompts for
    credentials (which would otherwise hang the worker on a private repo).
    """
    args = [
        "git",
        # Disable hooks: a checked-out repo must never run its own scripts.
        "-c", "core.hooksPath=/dev/null",
        # Refuse the local file protocol and credential helpers.
        "-c", "protocol.file.allow=never",
        "-c", "credential.helper=",
        "clone",
        "--depth", "1",
        "--no-tags",
        "--single-branch",
        "--no-recurse-submodules",
        "--quiet",
    ]
    if ref:
        args += ["--branch", ref]
    # "--" ends option parsing, so neither the URL nor dest can be read as flags.
    args += ["--", target.clone_url, str(dest)]

    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",      # never prompt — fail fast on private repos
        "GIT_CONFIG_NOSYSTEM": "1",      # ignore the system gitconfig
        "GIT_ASKPASS": "",               # no interactive askpass helper
        "HOME": str(dest.parent),        # do not read the invoking user's ~/.gitconfig
    }

    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=CLONE_TIMEOUT_SECONDS,
            env=env,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        raise RepositoryUrlError("Cloning the repository timed out.")
    except FileNotFoundError:
        raise RepositoryUrlError("git is not available on the server.")

    if proc.returncode != 0:
        raise RepositoryUrlError(_sanitize_git_error(proc.stderr))

    # The .git directory is history, not source — remove it before scanning so
    # the scanners see only the working tree and the workspace stays small.
    shutil.rmtree(dest / ".git", ignore_errors=True)

    return _measure_and_enforce_limits(dest)


def _measure_and_enforce_limits(root: Path) -> CloneResult:
    """Walk the checked-out tree, enforcing the size/count caps as it goes."""
    total = 0
    count = 0
    for dirpath, _dirs, files in os.walk(root):
        for fname in files:
            fpath = Path(dirpath) / fname
            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if size > MAX_SINGLE_FILE_BYTES:
                raise RepositoryUrlError("The repository contains a file over the size limit.")
            total += size
            count += 1
            if count > MAX_FILES:
                raise RepositoryUrlError("The repository has too many files to scan.")
            if total > MAX_WORKSPACE_BYTES:
                raise RepositoryUrlError("The repository is too large to scan.")
    if count == 0:
        raise RepositoryUrlError("The repository appears to be empty.")
    return CloneResult(file_count=count, total_bytes=total)

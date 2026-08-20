from __future__ import annotations

import io
import os
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path

# ----------------------------------------------------------------------
# Safe extraction of an uploaded repository archive.
#
# The upload is untrusted input, so extraction is the whole security surface of
# the repository-scan feature. Every defence here answers a specific attack:
#
#   * path traversal  — an entry named "../../etc/passwd" must not escape the
#     extraction root. Each target is resolved and checked to be inside it.
#   * zip bomb        — a small archive that expands to gigabytes. Total and
#     per-entry uncompressed size are capped, and the cap is enforced again
#     while streaming, because the size in the header can lie.
#   * entry flood     — hundreds of thousands of tiny entries. Entry count is
#     capped.
#   * symlink escape  — a symlink entry pointing outside the root. Symlinks are
#     never created; those entries are skipped.
#
# Nothing here executes anything from the archive. The extracted tree is read by
# the DevSecOps agent's file scanners and then deleted.
# ----------------------------------------------------------------------

# 25 MB compressed. The endpoint enforces this before we ever build a ZipFile.
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
# 250 MB total uncompressed across the archive.
MAX_UNCOMPRESSED_BYTES = 250 * 1024 * 1024
# 50 MB for any single file — a source repo has no legitimate need for more,
# and it bounds the damage one crafted entry can do.
MAX_SINGLE_FILE_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 20_000
_CHUNK = 64 * 1024


class ArchiveError(ValueError):
    """The archive is invalid or unsafe. Surfaced to the caller as a 422."""


@dataclass
class ExtractionResult:
    file_count: int
    total_bytes: int


def _is_within(root: Path, target: Path) -> bool:
    root_s = str(root)
    target_s = str(target)
    return target_s == root_s or target_s.startswith(root_s + os.sep)


def safe_extract_zip(data: bytes, dest: Path) -> ExtractionResult:
    """
    Extract `data` (a ZIP) into `dest`, or raise ArchiveError.

    `dest` must already exist and be empty. Returns how many files were written
    and their total size — the only repository facts the API reports back.
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ArchiveError("The upload is not a valid ZIP archive.") from exc

    infos = archive.infolist()
    if not infos:
        raise ArchiveError("The archive is empty.")
    if len(infos) > MAX_ENTRIES:
        raise ArchiveError(f"The archive has more than {MAX_ENTRIES} entries.")

    file_infos = [i for i in infos if not i.is_dir()]
    if not file_infos:
        raise ArchiveError("The archive contains no files.")

    declared_total = sum(i.file_size for i in file_infos)
    if declared_total > MAX_UNCOMPRESSED_BYTES:
        raise ArchiveError("The archive expands beyond the allowed size (possible zip bomb).")

    dest = dest.resolve()
    written = 0
    count = 0

    for info in infos:
        raw_name = info.filename
        normalized = raw_name.replace("\\", "/")

        # Absolute paths and Windows drive letters cannot be made relative to
        # the extraction root, so they are rejected outright rather than coerced.
        if normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":"):
            raise ArchiveError(f"Unsafe absolute path in archive: {raw_name!r}")

        target = (dest / normalized).resolve()
        if not _is_within(dest, target):
            raise ArchiveError(f"Path traversal blocked in archive: {raw_name!r}")

        # Symlinks are never materialized: a symlink to /etc or C:\ would let a
        # later read escape the sandbox. The entry is simply skipped.
        mode = (info.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(mode):
            continue

        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue

        if info.file_size > MAX_SINGLE_FILE_BYTES:
            raise ArchiveError(f"An entry exceeds the per-file size limit: {raw_name!r}")

        target.parent.mkdir(parents=True, exist_ok=True)
        entry_written = 0
        with archive.open(info) as src, open(target, "wb") as out:
            while True:
                chunk = src.read(_CHUNK)
                if not chunk:
                    break
                entry_written += len(chunk)
                # Enforced during the copy too: the header's file_size is not
                # trusted, so a lying entry is caught as it inflates.
                if entry_written > MAX_SINGLE_FILE_BYTES:
                    raise ArchiveError(f"An entry exceeds the per-file size limit: {raw_name!r}")
                if written + entry_written > MAX_UNCOMPRESSED_BYTES:
                    raise ArchiveError(
                        "The archive expands beyond the allowed size during extraction."
                    )
                out.write(chunk)
        written += entry_written
        count += 1

    if count == 0:
        raise ArchiveError("The archive contains no extractable files.")

    return ExtractionResult(file_count=count, total_bytes=written)


def safe_repository_name(filename: str | None) -> str:
    """A display name derived from the upload, with any path stripped."""
    base = os.path.basename((filename or "").replace("\\", "/")).strip()
    if base.lower().endswith(".zip"):
        base = base[: -len(".zip")]
    return base or "repository"

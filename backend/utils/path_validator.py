import os
import re
import zipfile
from pathlib import Path
from fastapi import HTTPException
from config import settings

GITHUB_URL_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def validate_github_url(url: str) -> str:
    """Validate authorized public GitHub HTTPS URLs and prevent SSRF."""
    clean = url.strip()
    m = GITHUB_URL_RE.match(clean)
    if not m:
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub URL. Use https://github.com/<owner>/<repository>",
        )
    owner, repo = m.group(1), m.group(2)
    return f"https://github.com/{owner}/{repo}.git"


def validate_local_directory(folder_path: str) -> Path:
    """Validate an authorized local directory path safely."""
    p = Path(folder_path.strip()).resolve()
    if not p.exists() or not p.is_dir():
        raise HTTPException(status_code=400, detail="Local project directory does not exist.")
    if p.is_symlink():
        raise HTTPException(status_code=400, detail="Symbolic link root directories are not permitted.")
    return p


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    """Safely extract a ZIP archive while preventing ZIP Slip, symlink, and size-bomb attacks."""
    total_uncompressed = 0
    dest_resolved = dest_dir.resolve()

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > settings.MAX_FILES_PER_SCAN * 2:
                raise HTTPException(status_code=400, detail="ZIP archive contains too many entries.")
            for info in infos:
                # Reject symlinks (Unix mode 0o120000 stored in external_attr >> 16)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise HTTPException(status_code=400, detail="Unsafe symbolic link detected in ZIP archive.")

                total_uncompressed += info.file_size
                if total_uncompressed > settings.MAX_ZIP_BYTES * 3:
                    raise HTTPException(status_code=400, detail="ZIP archive uncompressed size exceeds safety limit.")

                target = (dest_resolved / info.filename).resolve()
                if not str(target).startswith(str(dest_resolved)):
                    raise HTTPException(status_code=400, detail="Path traversal (ZIP Slip) detected in archive.")

            zf.extractall(dest_resolved)
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid or corrupted ZIP archive.")


def is_binary_file(path: Path) -> bool:
    """Quickly detect binary files by checking for null bytes in the first 2 KB."""
    try:
        with open(path, "rb") as f:
            chunk = f.read(2048)
        return b"\x00" in chunk
    except OSError:
        return True

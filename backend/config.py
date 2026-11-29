from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    APP_NAME: str = "RepoGuard"
    APP_TAGLINE: str = "Scan. Detect. Protect."
    APP_VERSION: str = "1.0.0"

    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'data' / 'repoguard.db').as_posix()}"
    ALLOWED_ORIGINS: list[str] = [
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ]

    # Resource & safety limits
    MAX_ZIP_BYTES: int = 50 * 1024 * 1024  # 50 MB
    MAX_FILES_PER_SCAN: int = 2000
    MAX_FILE_BYTES: int = 1024 * 1024  # 1 MB per text file
    MAX_GIT_HISTORY_COMMITS: int = 20
    EXCLUDED_DIRS: set[str] = {
        "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".git", ".pytest_cache"
    }

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
(BASE_DIR / "data").mkdir(parents=True, exist_ok=True)

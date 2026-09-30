from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "DocSleuth"
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    max_upload_mb: int = 50
    upload_dir: Path = Path("./data/uploads")
    report_dir: Path = Path("./reports")
    keep_uploads: bool = False
    enable_yara: bool = True
    log_level: str = "INFO"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="DOCSLEUTH_",
        extra="ignore",
    )

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


settings = Settings()

settings.upload_dir.mkdir(parents=True, exist_ok=True)
settings.report_dir.mkdir(parents=True, exist_ok=True)

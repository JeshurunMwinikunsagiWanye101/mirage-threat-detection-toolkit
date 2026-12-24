"""Environment-based configuration and logging setup (no secrets, safe local defaults)."""

from __future__ import annotations

import logging
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from .errors import ConfigError

PACKAGE_ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: Path, *, max_bytes: int = 64 * 1024) -> None:
    """Load simple KEY=VALUE pairs from a local .env file without overriding os.environ."""
    if not path.is_file():
        return
    if path.stat().st_size > max_bytes:
        raise ConfigError(f".env file exceeds {max_bytes} bytes: {path}")
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _int_env(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {value}")
    return value


def _bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    root: Path
    rules_dir: Path
    datasets_dir: Path
    expectations_file: Path
    attack_catalog: Path
    evidence_dir: Path
    output_dir: Path
    max_file_bytes: int
    case_sensitive: bool
    log_level: str
    log_file: Path | None

    @classmethod
    def from_env(cls, *, root: Path | None = None) -> Settings:
        base = Path(root or os.environ.get("MIRAGE_ROOT", PACKAGE_ROOT)).resolve()
        _load_dotenv(base / ".env")
        log_file_raw = os.environ.get("MIRAGE_LOG_FILE", "").strip()
        log_file: Path | None = None
        if log_file_raw:
            from .loader import resolve_within_root

            try:
                log_file = resolve_within_root(log_file_raw, base, label="MIRAGE_LOG_FILE")
            except Exception as exc:
                raise ConfigError(f"MIRAGE_LOG_FILE must stay within the project root: {exc}") from exc
        level = os.environ.get("MIRAGE_LOG_LEVEL", "WARNING").upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(f"MIRAGE_LOG_LEVEL invalid: {level!r}")
        return cls(
            root=base,
            rules_dir=(base / os.environ.get("MIRAGE_RULES_DIR", "rules")).resolve(),
            datasets_dir=(base / os.environ.get("MIRAGE_DATASETS_DIR", "datasets")).resolve(),
            expectations_file=(
                base / os.environ.get("MIRAGE_EXPECTATIONS_FILE", "datasets/expectations.json")
            ).resolve(),
            attack_catalog=(
                base / os.environ.get("MIRAGE_ATTACK_CATALOG", "config/attack_catalog.json")
            ).resolve(),
            evidence_dir=(base / os.environ.get("MIRAGE_EVIDENCE_DIR", "evidence")).resolve(),
            output_dir=(base / os.environ.get("MIRAGE_OUTPUT_DIR", "evidence/exports")).resolve(),
            max_file_bytes=_int_env("MIRAGE_MAX_FILE_BYTES", 2 * 1024 * 1024),
            case_sensitive=_bool_env("MIRAGE_CASE_SENSITIVE", False),
            log_level=level,
            log_file=log_file,
        )


def configure_logging(settings: Settings) -> logging.Logger:
    logger = logging.getLogger("detection_toolkit")
    logger.setLevel(getattr(logging, settings.log_level))
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(formatter)
    logger.addHandler(stream)
    if settings.log_file is not None:
        try:
            settings.log_file.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(settings.log_file, encoding="utf-8")
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except OSError as exc:
            raise ConfigError(f"Cannot open log file {settings.log_file}: {exc}") from exc
    return logger

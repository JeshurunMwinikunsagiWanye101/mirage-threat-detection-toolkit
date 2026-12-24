"""Structured error types for the detection toolkit."""

from __future__ import annotations


class ToolkitError(Exception):
    """Base error with a stable machine-readable code."""

    code = "TOOLKIT_ERROR"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code

    def format_user_message(self) -> str:
        return f"[{self.code}] {self}"


class ConfigError(ToolkitError):
    code = "CONFIG_ERROR"


class LoaderError(ToolkitError):
    code = "LOADER_ERROR"


class RuleValidationError(ToolkitError):
    code = "RULE_VALIDATION_ERROR"

    def __init__(self, message: str, issues: list[str] | None = None) -> None:
        super().__init__(message)
        self.issues = issues or []


class DatasetError(ToolkitError):
    code = "DATASET_ERROR"


class ReportError(ToolkitError):
    code = "REPORT_ERROR"

"""Typed errors with stable codes (plan S04, "Typed errors")."""

from __future__ import annotations


class BinaryLensError(Exception):
    """Base error. ``code`` is stable and safe to show; ``hint`` suggests a next step."""

    code = "BL_ERROR"
    exit_code = 6

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def to_dict(self) -> dict:
        out = {"code": self.code, "message": self.message}
        if self.hint:
            out["hint"] = self.hint
        return out


class RangeInvalid(BinaryLensError):
    code = "BL_RANGE_INVALID"
    exit_code = 3


class FormatUnsupported(BinaryLensError):
    code = "BL_FORMAT_UNSUPPORTED"
    exit_code = 3


class LimitExceeded(BinaryLensError):
    code = "BL_LIMIT"
    exit_code = 3


class AnalysisTimeout(BinaryLensError):
    code = "BL_TIMEOUT"
    exit_code = 4


class ResultInvalid(BinaryLensError):
    code = "BL_RESULT_INVALID"
    exit_code = 4


class StorageError(BinaryLensError):
    code = "BL_STORAGE"
    exit_code = 6


class NotFound(BinaryLensError):
    code = "BL_NOT_FOUND"
    exit_code = 2


class InvalidArgument(BinaryLensError):
    code = "BL_ARGUMENT"
    exit_code = 2


class IsolationRequired(BinaryLensError):
    """Unknown-origin files need the VM worker the full plan describes; this build refuses them."""

    code = "BL_ISOLATION_REQUIRED"
    exit_code = 5


class IntegrityError(BinaryLensError):
    """A stored blob, backup or report bundle does not match its recorded digest."""

    code = "BL_INTEGRITY"
    exit_code = 6

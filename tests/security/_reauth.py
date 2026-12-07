"""A recording re-authentication gate for service-level tests (S1B)."""

from typing import Optional


class RecordingGate:
    """Records every ``charge``/``succeeded`` call; optionally refuses charges."""

    def __init__(self, refuse_with: Optional[Exception] = None) -> None:
        self.calls: list[str] = []
        self._refuse_with = refuse_with

    def charge(self) -> None:
        self.calls.append("charge")
        if self._refuse_with is not None:
            raise self._refuse_with

    def succeeded(self) -> None:
        self.calls.append("succeeded")

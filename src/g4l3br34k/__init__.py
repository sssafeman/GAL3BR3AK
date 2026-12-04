"""G4L3BR34K: a blue-team harness for AI agents."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("g4l3br34k")
except PackageNotFoundError:  # pragma: no cover - only when run from a raw checkout
    __version__ = "0.0.0"

__all__ = ["__version__"]

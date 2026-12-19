"""TraceKeel: local, zero-upload flight recorder for AI coding-agent sessions."""

__version__ = "0.1.0"

from .parsers import Event, Session, Usage, parse_file, parse_text  # noqa: E402
from .analyzer import analyze  # noqa: E402

__all__ = ["__version__", "Event", "Session", "Usage", "parse_file", "parse_text", "analyze"]

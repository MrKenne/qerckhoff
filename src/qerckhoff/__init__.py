"""Qerckhoff: an educational cryptography scanner and learning lab."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("qerckhoff")
except PackageNotFoundError:  # running from a source tree that is not installed
    __version__ = "0.0.0+unknown"
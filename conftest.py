"""Repo-root conftest: make top-level packages (bench) importable in tests.

Loaded by pytest before collection, independent of ini-file precedence.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

#!/usr/bin/env python3
"""Regenerate fixtures/*.jsonl from tracekeel.samples (deterministic, fake canaries only)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from tracekeel.samples import write_all  # noqa: E402

if __name__ == "__main__":
    for p in write_all(HERE):
        print("wrote", p.name)

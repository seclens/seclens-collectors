"""Collect public first-party ByteDance/Volcano Engine security publications."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.bytedance_publications import run


def main():
    run("volcengine_velinux_security")


if __name__ == "__main__":
    main()

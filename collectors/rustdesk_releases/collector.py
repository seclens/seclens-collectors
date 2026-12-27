"""Collections from RustDesk 版本发布与安全修复."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch2 import run


def main():
    run("rustdesk_releases")


if __name__ == "__main__":
    main()

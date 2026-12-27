"""Collections from ZeroTier 安全状态 / 版本发布."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch2 import run


def main():
    run("zerotier_security")


if __name__ == "__main__":
    main()

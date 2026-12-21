"""Collections from oss-security 邮件列表."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources import run


def main():
    run("oss_security")


if __name__ == "__main__":
    main()

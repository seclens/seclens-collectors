"""Collections from 贝锐安全应急响应中心（向日葵 / 蒲公英）."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch2 import run


def main():
    run("oray_security")


if __name__ == "__main__":
    main()

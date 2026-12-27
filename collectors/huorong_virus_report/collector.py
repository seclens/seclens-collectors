"""Collections from 火绒安全实验室 病毒报告."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources_batch2 import run


def main():
    run("huorong_virus_report")


if __name__ == "__main__":
    main()

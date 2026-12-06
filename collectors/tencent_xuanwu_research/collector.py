"""First-party security publication collector."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.expansion_batch_a import run


def main():
    run('tencent_xuanwu_research')


if __name__ == "__main__":
    main()

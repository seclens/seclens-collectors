"""First-party security publications with acknowledged delivery."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.expansion_batch_c import run


def main():
    run('ollama_security_updates')


if __name__ == "__main__":
    main()

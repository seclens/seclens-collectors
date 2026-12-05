"""Official public source with durable confirmed delivery."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.official_pages import run_siemens


def main():
    run_siemens("siemens_security")


if __name__ == "__main__":
    main()

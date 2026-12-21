"""Collections from Zimbra Security Advisories."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.weekly_sources import run


def main():
    run("zimbra_security_advisories")


if __name__ == "__main__":
    main()

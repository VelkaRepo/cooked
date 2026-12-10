"""Module entrypoint for `python -m cooked`."""

import sys

from cooked.cli import main

if __name__ == "__main__":
    sys.exit(main())

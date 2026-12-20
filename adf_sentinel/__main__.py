"""``python3 -m adf_sentinel`` entrypoint."""

import sys

from adf_sentinel.cli import main

if __name__ == "__main__":
    sys.exit(main())

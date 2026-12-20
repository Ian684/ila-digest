"""Allow running as `python -m ila_digest`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

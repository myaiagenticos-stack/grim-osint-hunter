"""Entry point: ``python -m grim_hunter ...`` delegates to the CLI."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

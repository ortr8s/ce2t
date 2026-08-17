from __future__ import annotations

from ce2t.shell.interactive_shell import InteractiveShell


def main() -> None:
    InteractiveShell.create_default().run()


if __name__ == "__main__":
    main()

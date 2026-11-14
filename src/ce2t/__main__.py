from __future__ import annotations

import runpy
import sys


def main() -> None:
    # A frozen build has no interpreter behind sys.executable, so the workers'
    # "sys.executable -m ce2t.<module>" calls land here and are dispatched by hand.
    if len(sys.argv) == 3 and sys.argv[1] == "-m" and sys.argv[2].startswith("ce2t."):
        module = sys.argv[2]
        del sys.argv[1:]
        runpy.run_module(module, run_name="__main__", alter_sys=True)
        return

    from ce2t.shell.interactive_shell import InteractiveShell

    InteractiveShell.create_default().run()


if __name__ == "__main__":
    main()

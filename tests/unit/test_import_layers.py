import ast
from pathlib import Path

import ce2t

# Package -> the ce2t packages it may import. Top-level modules such as
# ce2t.exceptions are open to every package.
ALLOWED = {
    "models": set(),
    "config": set(),
    "codecs": {"models"},
    "transport": {"models", "codecs"},
    "workspace": {"models", "codecs"},
    "enumeration": {"models", "codecs", "transport"},
    "analysis": {"models", "codecs"},
    "application": {"models", "codecs", "transport", "workspace", "enumeration", "analysis"},
    "modules": {"models", "application"},
    "output": {"models", "modules"},
    "shell": {
        "models", "config", "transport", "workspace", "application", "modules", "output",
    },
}


def test_packages_import_only_the_layers_below_them() -> None:
    root = Path(ce2t.__file__).parent
    packages = {path.name for path in root.iterdir() if (path / "__init__.py").is_file()}
    assert packages == set(ALLOWED)

    violations = []
    for source in sorted(root.rglob("*.py")):
        package = source.relative_to(root).parts[0]
        if package not in packages:
            continue
        for node in ast.walk(ast.parse(source.read_text())):
            if isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            else:
                continue
            for name in names:
                parts = name.split(".")
                if parts[0] != "ce2t" or len(parts) < 2 or parts[1] not in packages:
                    continue
                if parts[1] != package and parts[1] not in ALLOWED[package]:
                    violations.append(f"{source.relative_to(root)} imports {name}")

    assert violations == []

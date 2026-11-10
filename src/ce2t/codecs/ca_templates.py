from __future__ import annotations


def parse_templates(data: bytes) -> tuple[tuple[str, str], ...]:
    text = data.decode("utf-16-le")
    if not text.endswith("\0") or "\0" in text[:-1]:
        raise ValueError("Invalid CA template list terminator")
    text = text[:-1]
    if not text:
        return ()
    if not text.endswith("\n"):
        raise ValueError("Unterminated CA template pair")
    parts = text[:-1].split("\n")
    if len(parts) % 2:
        raise ValueError("Incomplete CA template pair")
    entries = tuple(zip(parts[::2], parts[1::2], strict=True))
    names: set[str] = set()
    for name, oid in entries:
        if not name or name != name.strip() or any(ord(c) < 32 for c in name + oid):
            raise ValueError("Invalid CA template name or OID")
        if name.casefold() in names:
            raise ValueError("Duplicate CA template name")
        names.add(name.casefold())
    return entries


def encode_templates(entries: tuple[tuple[str, str], ...]) -> bytes:
    data = ("".join(f"{name}\n{oid}\n" for name, oid in entries) + "\0").encode("utf-16-le")
    if parse_templates(data) != entries:
        raise ValueError("Template name or OID contains a separator")
    return data


def same_templates(left: bytes, right: bytes) -> bool:
    # AD is case-insensitive for names and the server may reorder its set of templates.
    return {name.casefold(): oid for name, oid in parse_templates(left)} == {
        name.casefold(): oid for name, oid in parse_templates(right)
    }

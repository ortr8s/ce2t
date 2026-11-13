from __future__ import annotations

import sys

from prompt_toolkit.application import Application
from prompt_toolkit.filters import has_focus
from prompt_toolkit.input import Input
from prompt_toolkit.key_binding import KeyBindings, KeyPressEvent
from prompt_toolkit.key_binding.bindings.scroll import scroll_page_down, scroll_page_up
from prompt_toolkit.layout import HSplit, Layout, Window
from prompt_toolkit.layout.controls import FormattedTextControl
from prompt_toolkit.output import Output
from prompt_toolkit.search import start_search
from prompt_toolkit.widgets import SearchToolbar, TextArea

KEYS = " q quit | arrows, PgUp, PgDn, space, b scroll | g top | G end | / search | n next "


def view(text: str, title: str) -> None:
    """Show text in the viewer, or print it when no terminal is attached."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.stdout.write(text)
        return
    viewer(text, title).run()


def viewer(
    text: str, title: str, *, input: Input | None = None, output: Output | None = None
) -> Application[None]:
    search = SearchToolbar()
    area = TextArea(
        text=text, read_only=True, scrollbar=True, wrap_lines=False, search_field=search
    )
    reading = has_focus(area)
    bindings = KeyBindings()

    @bindings.add("q", filter=reading)
    @bindings.add("c-c")
    def _quit(event: KeyPressEvent) -> None:
        event.app.exit()

    @bindings.add("g", filter=reading)
    def _top(event: KeyPressEvent) -> None:
        area.buffer.cursor_position = 0

    @bindings.add("G", filter=reading)
    def _end(event: KeyPressEvent) -> None:
        area.buffer.cursor_position = len(area.buffer.text)

    bindings.add(" ", filter=reading)(scroll_page_down)
    bindings.add("b", filter=reading)(scroll_page_up)

    @bindings.add("/", filter=reading)
    def _search(event: KeyPressEvent) -> None:
        start_search(area.control)

    @bindings.add("n", filter=reading)
    def _next(event: KeyPressEvent) -> None:
        area.buffer.apply_search(area.control.search_state, include_current_position=False)

    def bar(content: str) -> Window:
        return Window(FormattedTextControl(content), height=1, style="reverse")

    return Application(
        layout=Layout(HSplit([bar(f" {title}"), area, search, bar(KEYS)]), focused_element=area),
        key_bindings=bindings,
        full_screen=True,
        enable_page_navigation_bindings=True,
        input=input,
        output=output,
    )

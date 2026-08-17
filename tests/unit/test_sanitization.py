from ce2t.output.sanitization import terminal_safe


def test_terminal_control_characters_are_removed() -> None:
    assert terminal_safe("safe\x1b[31mred\x00") == "safe[31mred"

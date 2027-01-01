"""The public export loses its comments and nothing else."""

import importlib.util
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[2] / "scripts" / "tools" / "strip_comments.py"
spec = importlib.util.spec_from_file_location("strip_comments", TOOL)
assert spec and spec.loader
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def _parsed(name: str, source: str) -> str:
    pytest.importorskip("tree_sitter")
    return tool.strip(name, source.encode()).decode()


def test_python_keeps_strings_and_directives() -> None:
    source = (
        "#!/usr/bin/env python3\n# SE-02: why\n\nimport os  # noqa: F401 - prose\n"
        'x = "# text"  # note\nż = 1  # note\n'
    )
    assert tool.strip("a.py", source.encode()).decode() == (
        "#!/usr/bin/env python3\n\nimport os  # noqa: F401\n" 'x = "# text"\nż = 1\n'
    )


def test_shell_keeps_heredoc_and_expansions() -> None:
    body = "cat <<EOF\n# data\nEOF\n"
    source = f"#!/bin/sh\n# why\n# shellcheck disable=SC2034\nx=${{y#a}} # note\n{body}"
    assert _parsed("a.sh", source) == (
        f"#!/bin/sh\n# shellcheck disable=SC2034\nx=${{y#a}}\n{body}"
    )


def test_javascript_keeps_urls_and_line_breaks() -> None:
    source = '/** doc */\nconst u = "https://x"; // note\nreturn_(1) /* a\nb */ + 2;\n'
    assert _parsed("a.js", source) == 'const u = "https://x";\nreturn_(1) \n + 2;\n'


def test_html_css_and_template_comments() -> None:
    source = (
        "<!-- a -->\n<p>x</p>{# b #}\n<style>/* c */\np { color: red; }</style>\n"
        "<script>// d\nconst a = {{ value }};</script>\n"
    )
    result = _parsed("a.html", source)
    assert "<p>x</p>\n" in result
    assert "p { color: red; }" in result
    assert "const a = {{ value }};" in result
    assert not any(mark in result for mark in ("<!--", "{#", "/*", "//"))


def test_config_keeps_values_with_hash_and_build_marker() -> None:
    source = b'# doc\ncolor = "#fff"\nkey value  # note\n'
    assert tool.strip("a.conf", source) == b'color = "#fff"\nkey value\n'
    marker = "export A=1 # note\n# END OF CONFIGURATION\n"
    assert _parsed("config/system.conf", marker) == (
        "export A=1\n# END OF CONFIGURATION\n"
    )


def test_third_party_and_licence_notices_stay() -> None:
    source = b"# Copyright (c) 2020 Somebody\nx = 1  # note\n"
    assert tool.strip("tools/third_party/a.py", source) == source
    assert tool.strip("a.py", source) == b"# Copyright (c) 2020 Somebody\nx = 1\n"


def test_python_docstrings_go_and_empty_bodies_stay_valid() -> None:
    source = (
        '"""Module."""\n\nimport os\n\n\nclass E(Exception):\n    """Why."""\n\n\n'
        'def f():\n    """Text\n    more."""\n    return "x"  # note\n'
    )
    assert tool.strip("a.py", source.encode()).decode() == (
        "import os\n\n\nclass E(Exception):\n    pass\n\n\n"
        'def f():\n    return "x"\n'
    )
    script = b'"""Help."""\n\nprint(__doc__)\n'
    assert tool.strip("a.py", script) == script


def test_openssl_recipe_covered_by_a_digest_is_left_alone() -> None:
    source = b"# why\npkgname=openssl\n"
    assert tool.strip("image/build-lib/openssl-security/APKBUILD", source) == source

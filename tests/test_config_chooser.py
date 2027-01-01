import importlib.util
import io
import os
import sys
import tempfile

import pytest

_first_boot_dir = os.path.join(
    os.path.dirname(__file__), "..", "router", "system", "first-boot"
)
if _first_boot_dir not in sys.path:
    sys.path.insert(0, _first_boot_dir)

_spec = importlib.util.spec_from_file_location(
    "config_chooser",
    os.path.join(_first_boot_dir, "config-chooser.py"),
)
config_chooser = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(config_chooser)

SystemConfParser = config_chooser.SystemConfParser
Export = config_chooser.Export
SectionHeader = config_chooser.SectionHeader
Comment = config_chooser.Comment
Blank = config_chooser.Blank
EditorField = config_chooser.EditorField
EditorSection = config_chooser.EditorSection
KeyboardInput = config_chooser.KeyboardInput
HIDDEN_SECTIONS = config_chooser.HIDDEN_SECTIONS
READONLY_KEYS = config_chooser.READONLY_KEYS
KEY_UP = config_chooser.KEY_UP
KEY_DOWN = config_chooser.KEY_DOWN
KEY_ENTER = config_chooser.KEY_ENTER
KEY_ESC = config_chooser.KEY_ESC
KEY_BACKSPACE = config_chooser.KEY_BACKSPACE
KEY_TAB = config_chooser.KEY_TAB
KEY_PAGEUP = config_chooser.KEY_PAGEUP
KEY_PAGEDOWN = config_chooser.KEY_PAGEDOWN

SYSTEM_CONF_PATH = os.path.join(
    os.path.dirname(__file__), "..", "config", "system.conf"
)


class TestSystemConfParser:

    def test_parse_real_config(self):
        parser = SystemConfParser()
        assert parser.parse(SYSTEM_CONF_PATH) is True
        assert len(parser.lines) > 0
        assert len(parser.sections) > 0

    def test_parse_nonexistent_file(self):
        parser = SystemConfParser()
        assert parser.parse("/nonexistent/system.conf") is False

    def test_round_trip_preserves_content(self):
        parser = SystemConfParser()
        assert parser.parse(SYSTEM_CONF_PATH)
        original = open(SYSTEM_CONF_PATH, encoding="utf-8").read()
        serialized = parser.serialize()
        orig_lines = original.splitlines()
        ser_lines = serialized.splitlines()
        assert len(orig_lines) == len(
            ser_lines
        ), f"Line count mismatch: {len(orig_lines)} vs {len(ser_lines)}"
        for i, (orig, ser) in enumerate(zip(orig_lines, ser_lines)):
            assert (
                orig == ser
            ), f"Line {i+1} differs:\n  orig: {orig!r}\n  ser:  {ser!r}"

    def test_sections_found(self):
        parser = SystemConfParser()
        parser.parse(SYSTEM_CONF_PATH)
        section_names = [s.name for s in parser.sections]
        assert any("SYSTEM IDENTITY" in n for n in section_names)
        assert any("NETWORK" in n.upper() for n in section_names)
        assert any("DNS" in n.upper() for n in section_names)
        assert any("SECURITY" in n.upper() for n in section_names)

    def test_hidden_sections_excluded(self):
        parser = SystemConfParser()
        parser.parse(SYSTEM_CONF_PATH)
        section_names = [s.name.upper() for s in parser.sections]
        for hidden in HIDDEN_SECTIONS:
            assert not any(
                hidden in name for name in section_names
            ), f"Hidden section '{hidden}' found in editor sections"

    def test_exports_have_keys_and_values(self):
        parser = SystemConfParser()
        parser.parse(SYSTEM_CONF_PATH)
        exports = parser.get_all_exports()
        assert len(exports) > 50
        for export in exports:
            assert export.key, f"Export has empty key: {export.raw}"

    def test_readonly_keys_detected(self):
        parser = SystemConfParser()
        parser.parse(SYSTEM_CONF_PATH)
        exports = parser.get_all_exports()
        exports_by_key = {e.key: e for e in exports}
        for key in READONLY_KEYS:
            if key in exports_by_key:
                assert exports_by_key[key].readonly, f"Key {key} should be readonly"

    def test_shell_expansion_detected_readonly(self):
        parser = SystemConfParser()
        parser.parse(SYSTEM_CONF_PATH)
        exports = parser.get_all_exports()
        exports_by_key = {e.key: e for e in exports}
        if "EXPECTED_WAN_INTERFACE" in exports_by_key:
            assert exports_by_key["EXPECTED_WAN_INTERFACE"].readonly


class TestSystemConfParserModification:

    def _parse_minimal_conf(self, content: str) -> SystemConfParser:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".conf", delete=False, encoding="utf-8"
        ) as f:
            f.write(content)
            f.flush()
            path = f.name
        try:
            parser = SystemConfParser()
            assert parser.parse(path)
            return parser
        finally:
            os.unlink(path)

    def test_modify_value(self):
        conf = (
            "# ============================================================================\n"
            "# SYSTEM IDENTITY\n"
            "# ============================================================================\n"
            "\n"
            "# System hostname\n"
            'export GADNET_HOSTNAME="gadnet.local"\n'
        )
        parser = self._parse_minimal_conf(conf)
        exports = parser.get_all_exports()
        assert len(exports) == 1
        assert exports[0].key == "GADNET_HOSTNAME"
        assert exports[0].value == "gadnet.local"

        exports[0].modified_value = "myrouter.local"
        assert parser.has_modifications()

        serialized = parser.serialize()
        assert 'export GADNET_HOSTNAME="myrouter.local"' in serialized

    def test_unmodified_value_preserves_original(self):
        conf = 'export ROUTER_IP="192.168.1.1"  # Main router\n'
        parser = self._parse_minimal_conf(conf)
        exports = parser.get_all_exports()
        assert exports[0].modified_value is None
        serialized = parser.serialize()
        assert 'export ROUTER_IP="192.168.1.1"  # Main router' in serialized

    def test_no_modifications_flag(self):
        conf = 'export FOO="bar"\n'
        parser = self._parse_minimal_conf(conf)
        assert not parser.has_modifications()

    def test_comments_preserved(self):
        conf = "# This is a comment\n" 'export KEY="value"\n' "# Another comment\n"
        parser = self._parse_minimal_conf(conf)
        serialized = parser.serialize()
        assert "# This is a comment" in serialized
        assert "# Another comment" in serialized


class TestKeyToLabel:

    def test_simple_key(self):
        assert SystemConfParser._key_to_label("ROUTER_IP") == "Router Ip"

    def test_prefix_stripping(self):
        assert SystemConfParser._key_to_label("GADNET_HOSTNAME") == "Hostname"
        assert SystemConfParser._key_to_label("REDIS_HOST") == "Host"
        assert SystemConfParser._key_to_label("IPV6_ENABLED") == "Enabled"

    def test_no_prefix_match(self):
        label = SystemConfParser._key_to_label("TIMEZONE")
        assert label == "Timezone"


class TestLabelDeduplication:

    def _parse_minimal_conf(self, content: str) -> SystemConfParser:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".conf", delete=False, encoding="utf-8"
        ) as f:
            f.write(content)
            f.flush()
            path = f.name
        try:
            parser = SystemConfParser()
            assert parser.parse(path)
            return parser
        finally:
            os.unlink(path)

    def test_no_duplicate_labels_in_any_section(self):
        parser = SystemConfParser()
        parser.parse(SYSTEM_CONF_PATH)
        for section in parser.sections:
            labels = [f.label for f in section.fields]
            duplicates = [l for l in labels if labels.count(l) > 1]
            assert (
                not duplicates
            ), f"Section '{section.name}' has duplicate labels: {set(duplicates)}"

    def test_duplicate_key_deduplication(self):
        conf = (
            "# ============================================================================\n"
            "# TEST SECTION\n"
            "# ============================================================================\n"
            '\nexport MY_KEY="first"\n'
            'export MY_KEY="second"\n'
        )
        parser = self._parse_minimal_conf(conf)
        assert len(parser.sections) == 1
        fields = parser.sections[0].fields
        assert len(fields) == 1
        assert fields[0].export.value == "second"

    def test_ambiguous_labels_use_full_key(self):
        conf = (
            "# ============================================================================\n"
            "# DNS CONFIG\n"
            "# ============================================================================\n"
            '\nexport DOT_ENABLED="true"\n'
            'export DOH_ENABLED="false"\n'
        )
        parser = self._parse_minimal_conf(conf)
        fields = parser.sections[0].fields
        labels = [f.label for f in fields]
        assert "Dot Enabled" in labels
        assert "Doh Enabled" in labels
        assert "Enabled" not in labels

    def test_unique_label_still_stripped(self):
        conf = (
            "# ============================================================================\n"
            "# NET CONFIG\n"
            "# ============================================================================\n"
            '\nexport REDIS_HOST="127.0.0.1"\n'
            'export REDIS_PORT="6379"\n'
        )
        parser = self._parse_minimal_conf(conf)
        fields = parser.sections[0].fields
        labels = {f.label for f in fields}
        assert "Host" in labels
        assert "Port" in labels


class TestSectionClassification:

    def test_hidden_sections(self):
        assert SystemConfParser._is_hidden_section("BUILD CONFIGURATION")
        assert SystemConfParser._is_hidden_section("PATH CONFIGURATION")
        assert SystemConfParser._is_hidden_section(
            "TERMINAL OUTPUT COLORS - DISABLED FOR CLEAN LOGS"
        )

    def test_hidden_sections_case_insensitive(self):
        assert SystemConfParser._is_hidden_section("build configuration")
        assert SystemConfParser._is_hidden_section("Path Configuration")

    def test_editable_sections(self):
        assert not SystemConfParser._is_hidden_section("SYSTEM IDENTITY")
        assert not SystemConfParser._is_hidden_section("NETWORK CONFIGURATION")
        assert not SystemConfParser._is_hidden_section("DNS CONFIGURATION")
        assert not SystemConfParser._is_hidden_section("SECURITY CONFIGURATION")


@pytest.mark.skipif(
    os.name == "nt",
    reason="Keyboard input tests require Unix select() on pipes",
)
class TestKeyboardInputDecoding:

    def _make_input_with_bytes(self, byte_sequence: bytes) -> KeyboardInput:
        kb = KeyboardInput.__new__(KeyboardInput)
        kb.tty_path = "/dev/null"
        kb._old_settings = None
        kb._file = None

        r_fd, w_fd = os.pipe()
        os.write(w_fd, byte_sequence)
        os.close(w_fd)
        kb._fd = r_fd
        return kb

    def test_enter_key(self):
        kb = self._make_input_with_bytes(b"\r")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_ENTER
        finally:
            kb.close()

    def test_escape_key_alone(self):
        kb = self._make_input_with_bytes(b"\x1b")
        try:
            result = kb.read_key(timeout_secs=1.0)
            assert result == KEY_ESC
        finally:
            kb.close()

    def test_arrow_up(self):
        kb = self._make_input_with_bytes(b"\x1b[A")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_UP
        finally:
            kb.close()

    def test_arrow_down(self):
        kb = self._make_input_with_bytes(b"\x1b[B")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_DOWN
        finally:
            kb.close()

    def test_backspace(self):
        kb = self._make_input_with_bytes(b"\x7f")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_BACKSPACE
        finally:
            kb.close()

    def test_tab(self):
        kb = self._make_input_with_bytes(b"\t")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_TAB
        finally:
            kb.close()

    def test_printable_char(self):
        kb = self._make_input_with_bytes(b"a")
        try:
            assert kb.read_key(timeout_secs=1.0) == "a"
        finally:
            kb.close()

    def test_digit_char(self):
        kb = self._make_input_with_bytes(b"1")
        try:
            assert kb.read_key(timeout_secs=1.0) == "1"
        finally:
            kb.close()

    def test_timeout_returns_none(self):
        kb = KeyboardInput.__new__(KeyboardInput)
        kb._old_settings = None
        kb._file = None
        r_fd, w_fd = os.pipe()
        os.close(w_fd)
        kb._fd = r_fd
        try:
            result = kb.read_key(timeout_secs=0.01)
            assert result is None
        finally:
            kb.close()

    def test_page_up(self):
        kb = self._make_input_with_bytes(b"\x1b[5~")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_PAGEUP
        finally:
            kb.close()

    def test_page_down(self):
        kb = self._make_input_with_bytes(b"\x1b[6~")
        try:
            assert kb.read_key(timeout_secs=1.0) == KEY_PAGEDOWN
        finally:
            kb.close()

    def test_delete_key_fully_consumed(self):
        kb = self._make_input_with_bytes(b"\x1b[3~")
        try:
            result = kb.read_key(timeout_secs=1.0)
            assert result == KEY_ESC
            assert kb.read_key(timeout_secs=0.01) is None
        finally:
            kb.close()

    def test_f5_key_fully_consumed(self):
        kb = self._make_input_with_bytes(b"\x1b[15~")
        try:
            result = kb.read_key(timeout_secs=1.0)
            assert result == KEY_ESC
            assert kb.read_key(timeout_secs=0.01) is None
        finally:
            kb.close()

    def test_csi_followed_by_regular_key(self):
        kb = self._make_input_with_bytes(b"\x1b[3~a")
        try:
            result = kb.read_key(timeout_secs=1.0)
            assert result == KEY_ESC
            assert kb.read_key(timeout_secs=1.0) == "a"
        finally:
            kb.close()


class TestEditorFieldNavigation:

    def _make_sections(self) -> list[EditorSection]:
        export1 = Export(
            raw='export FOO="bar"',
            key="FOO",
            value="bar",
            section="TEST",
            description="Test field",
        )
        export2 = Export(
            raw='export BAZ="qux"',
            key="BAZ",
            value="qux",
            section="TEST",
            description="Another field",
        )
        export3 = Export(
            raw='export RO="val"',
            key="RO",
            value="val",
            section="TEST2",
            description="Readonly",
            readonly=True,
        )
        return [
            EditorSection(
                name="TEST SECTION",
                fields=[
                    EditorField(export=export1, label="Foo"),
                    EditorField(export=export2, label="Baz"),
                ],
            ),
            EditorSection(
                name="TEST2 SECTION",
                fields=[EditorField(export=export3, label="Ro")],
            ),
        ]

    def test_flat_list_has_headers_and_fields(self):
        EditorScreen = config_chooser.EditorScreen
        from rich.console import Console

        con = Console(file=io.StringIO(), force_terminal=True, width=80)
        kb = KeyboardInput.__new__(KeyboardInput)
        kb._fd = None
        kb._old_settings = None
        kb._file = None

        sections = self._make_sections()
        editor = EditorScreen(con, kb, sections)

        assert len(editor._flat_fields) == 5
        assert isinstance(editor._flat_fields[0], str)
        assert isinstance(editor._flat_fields[1], EditorField)
        assert isinstance(editor._flat_fields[2], EditorField)
        assert isinstance(editor._flat_fields[3], str)
        assert isinstance(editor._flat_fields[4], EditorField)

    def test_cursor_starts_on_first_field(self):
        EditorScreen = config_chooser.EditorScreen
        from rich.console import Console

        con = Console(file=io.StringIO(), force_terminal=True, width=80)
        kb = KeyboardInput.__new__(KeyboardInput)
        kb._fd = None
        kb._old_settings = None
        kb._file = None

        sections = self._make_sections()
        editor = EditorScreen(con, kb, sections)

        assert editor._cursor == 1
        assert isinstance(editor._flat_fields[editor._cursor], EditorField)


class TestAtomicWrite:

    def test_atomic_write_creates_file(self):
        ConfigChooserApp = config_chooser.ConfigChooserApp

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.conf")
            content = 'export FOO="bar"\n'
            assert ConfigChooserApp._atomic_write(path, content)
            assert open(path, encoding="utf-8").read() == content

    def test_atomic_write_overwrites_existing(self):
        ConfigChooserApp = config_chooser.ConfigChooserApp

        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "test.conf")
            open(path, "w", encoding="utf-8").write("old content\n")
            new_content = "new content\n"
            assert ConfigChooserApp._atomic_write(path, new_content)
            assert open(path, encoding="utf-8").read() == new_content

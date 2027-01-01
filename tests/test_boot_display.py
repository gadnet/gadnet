import importlib.util
import io
import os
import sys
import time
from unittest import mock

import pytest

_first_boot_dir = os.path.join(
    os.path.dirname(__file__), "..", "router", "system", "first-boot"
)
if _first_boot_dir not in sys.path:
    sys.path.insert(0, _first_boot_dir)

_spec = importlib.util.spec_from_file_location(
    "boot_display",
    os.path.join(_first_boot_dir, "boot-display.py"),
)
boot_display = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(boot_display)

RichBootDisplay = boot_display.RichBootDisplay


@pytest.fixture
def unopenable_tty(tmp_path):
    return str(tmp_path / "missing-device-directory" / "tty")


FifoListener = boot_display.FifoListener
parse_message = boot_display.parse_message
read_pin_file = boot_display.read_pin_file
disable_console_blanking = boot_display.disable_console_blanking
PIN_DEFAULT_VALIDITY_SECS = boot_display.PIN_DEFAULT_VALIDITY_SECS
resolve_setup_urls = boot_display.resolve_setup_urls


class TestParseMessage:
    def test_shutdown(self):
        msg_type, data = parse_message("SHUTDOWN")
        assert msg_type == "SHUTDOWN"
        assert data == {}

    def test_msg(self):
        msg_type, data = parse_message("MSG:Hello world")
        assert msg_type == "MSG"
        assert data["text"] == "Hello world"

    def test_msg_with_colons(self):
        msg_type, data = parse_message("MSG:[2025-01-01 12:00:00] Starting")
        assert msg_type == "MSG"
        assert data["text"] == "[2025-01-01 12:00:00] Starting"

    def test_msg_empty(self):
        msg_type, data = parse_message("MSG:")
        assert msg_type == "MSG"
        assert data["text"] == ""

    def test_progress(self):
        msg_type, data = parse_message(
            "PROGRESS:1:3:14:in_progress:Installing packages"
        )
        assert msg_type == "PROGRESS"
        assert data["stage"] == 1
        assert data["phase"] == 3
        assert data["total"] == 14
        assert data["status"] == "in_progress"
        assert data["desc"] == "Installing packages"

    def test_progress_stage2(self):
        msg_type, data = parse_message("PROGRESS:2:10:12:completed:Health checks")
        assert msg_type == "PROGRESS"
        assert data["stage"] == 2
        assert data["phase"] == 10
        assert data["total"] == 12

    def test_progress_invalid(self):
        msg_type, data = parse_message("PROGRESS:bad:data")
        assert msg_type is None

    def test_wifi(self):
        msg_type, data = parse_message("WIFI:GADNET-SETUP:mypassword123")
        assert msg_type == "WIFI"
        assert data["ssid"] == "GADNET-SETUP"
        assert data["password"] == "mypassword123"

    def test_wifi_password_with_colon(self):
        msg_type, data = parse_message("WIFI:GADNET-SETUP:pass:word:123")
        assert msg_type == "WIFI"
        assert data["ssid"] == "GADNET-SETUP"
        assert data["password"] == "pass:word:123"

    def test_unknown_message(self):
        msg_type, data = parse_message("UNKNOWN:something")
        assert msg_type is None
        assert data is None

    def test_empty_message(self):
        msg_type, data = parse_message("")
        assert msg_type is None

    def test_none_message(self):
        msg_type, data = parse_message(None)
        assert msg_type is None

    def test_mode_progress_unrecognized(self):
        msg_type, data = parse_message("MODE:progress")
        assert msg_type is None

    def test_mode_unknown(self):
        msg_type, data = parse_message("MODE:something_else")
        assert msg_type is None


class TestRichBootDisplay:
    @pytest.fixture
    def display(self, unopenable_tty):
        d = RichBootDisplay(tty_path=unopenable_tty)
        yield d
        d.close()

    def test_default_mode_is_progress(self, display):
        assert display.mode == "progress"

    def test_add_terminal_line(self, display):
        display.add_terminal_line("Hello")
        assert len(display.terminal_lines) == 1
        assert display.terminal_lines[0] == "Hello"

    def test_scroll_buffer_truncation(self, display):
        for i in range(100):
            display.add_terminal_line(f"Line {i}")
        assert len(display.terminal_lines) <= display.MAX_TERMINAL_LINES
        assert display.terminal_lines[-1] == "Line 99"

    def test_update_progress(self, display):
        display.update_progress(2, 5, 12, "in_progress", "Testing")
        assert display.stage == 2
        assert display.phase == 5
        assert display.total_phases == 12
        assert display.phase_desc == "Testing"

    def test_update_progress_zero_total(self, display):
        display.update_progress(1, 0, 0, "starting", "Init")
        assert display.total_phases == 1

    def test_set_wifi_mode(self, display):
        display.set_wifi_mode("TestSSID", "TestPass")
        assert display.mode == "wifi"
        assert display.wifi_ssid == "TestSSID"
        assert display.wifi_password == "TestPass"

    def test_render_progress_no_exception(self, display):
        display.add_terminal_line("Boot started")
        display.update_progress(1, 3, 14, "in_progress", "Packages")
        display.render()

    def test_render_wifi_no_exception(self, display):
        display.set_wifi_mode("GADNET-SETUP", "password123")
        display.update_pin("123456", time.time() + 90)
        display.render()

    def test_render_wifi_no_pin_no_exception(self, display):
        display.set_wifi_mode("GADNET-SETUP", "password123")
        display.render()

    def test_pin_formatting(self, display):
        display.update_pin("123456", time.time() + 90)
        assert display.pin == "123456"

    def test_pin_validity_secs(self, display):
        display.update_pin("123456", time.time() + 60, validity_secs=60)
        assert display.pin_validity_secs == 60

    def test_progress_pct_starting_phase(self, display):
        display.update_progress(2, 14, 14, "starting", "Final phase")
        assert display._calculate_progress_pct() == 92

    def test_progress_pct_completed_phase(self, display):
        display.update_progress(2, 14, 14, "completed", "Final phase")
        assert display._calculate_progress_pct() == 100

    def test_progress_pct_first_phase_starting(self, display):
        display.update_progress(1, 1, 14, "starting", "First phase")
        assert display._calculate_progress_pct() == 0

    def test_progress_pct_in_progress_phase(self, display):
        display.update_progress(1, 7, 14, "in_progress", "Mid phase")
        assert display._calculate_progress_pct() == 42


class TestRenderOutputContent:
    @pytest.fixture
    def display_with_buffer(self, unopenable_tty):
        buf = io.StringIO()
        d = RichBootDisplay(tty_path=unopenable_tty)
        from rich.console import Console

        d.tty_file = buf
        d.console = Console(file=buf, force_terminal=True, color_system=None, width=80)
        d._buffer = io.StringIO()
        d._buffer_console = Console(
            file=d._buffer, force_terminal=True, color_system=None, width=80
        )
        yield d, buf
        d.close()

    def test_progress_output_contains_phase_info(self, display_with_buffer):
        display, buf = display_with_buffer
        display.update_progress(1, 3, 14, "in_progress", "Installing packages")
        display.add_terminal_line("Boot started")
        display.render()
        output = buf.getvalue()
        assert "Phase 3" in output
        assert "14" in output
        assert "Installing packages" in output

    def test_progress_output_shows_activity_log(self, display_with_buffer):
        display, buf = display_with_buffer
        display.update_progress(1, 3, 14, "in_progress", "Installing packages")
        display.add_terminal_line("Boot started")
        display.render()
        output = buf.getvalue()
        assert "Recent Activity" in output
        assert "Boot started" in output

    def test_progress_output_no_activity_log_when_empty(self, display_with_buffer):
        display, buf = display_with_buffer
        display.update_progress(1, 3, 14, "in_progress", "Installing packages")
        display.render()
        output = buf.getvalue()
        assert "Recent Activity" not in output

    def test_activity_log_error_styling(self, display_with_buffer):
        display, buf = display_with_buffer
        display.update_progress(1, 3, 14, "in_progress", "Installing packages")
        display.add_terminal_line("[2025-01-01 12:00:00 UTC] [ERROR] Something failed")
        display.render()
        output = buf.getvalue()
        assert "Something failed" in output

    def test_activity_log_warn_styling(self, display_with_buffer):
        display, buf = display_with_buffer
        display.update_progress(1, 3, 14, "in_progress", "Installing packages")
        display.add_terminal_line("[2025-01-01 12:00:00 UTC] [WARN] Low disk space")
        display.render()
        output = buf.getvalue()
        assert "Low disk space" in output

    def test_progress_output_contains_stage_info(self, display_with_buffer):
        display, buf = display_with_buffer
        display.update_progress(1, 3, 14, "in_progress", "Installing packages")
        display.render()
        output = buf.getvalue()
        assert "Stage 1/2" in output
        assert "SYSTEM SETUP" in output

    def test_wifi_output_contains_ssid(self, display_with_buffer):
        display, buf = display_with_buffer
        display.set_wifi_mode("GADNET-TEST-NET", "secretpass")
        display.render()
        output = buf.getvalue()
        assert "GADNET-TEST-NET" in output
        assert "secretpass" in output

    def test_admin_registered_output_contains_success(self, display_with_buffer):
        display, buf = display_with_buffer
        display.set_admin_registered_mode(countdown_secs=10)
        display.render()
        output = buf.getvalue()
        assert "Admin Registered" in output
        assert "Setup Complete" in output
        assert "admin.gadnet" in output

    def test_admin_registered_output_contains_countdown(self, display_with_buffer):
        display, buf = display_with_buffer
        display.set_admin_registered_mode(countdown_secs=10)
        display.render()
        output = buf.getvalue()
        assert "Closing this display in" in output

    def test_wifi_output_contains_pin(self, display_with_buffer):
        display, buf = display_with_buffer
        display.set_wifi_mode("GADNET-SETUP", "pw123")
        display.update_pin("987654", time.time() + 90)
        display.render()
        output = buf.getvalue()
        assert "987" in output
        assert "654" in output

    def test_wifi_output_contains_setup_url_wide(self, display_with_buffer):
        display, buf = display_with_buffer
        display.set_wifi_mode("GADNET-SETUP", "pw123")
        display.render()
        output = buf.getvalue()
        assert "URL:" in output
        assert "http://setup.gadnet.lan" in output
        assert "http://192.168.1.1" in output

    def test_wifi_output_contains_setup_url_narrow(self, unopenable_tty):
        from rich.console import Console

        buf = io.StringIO()
        display = RichBootDisplay(tty_path=unopenable_tty)
        try:
            display.tty_file = buf
            display.console = Console(
                file=buf, force_terminal=True, color_system=None, width=50
            )
            display._buffer = io.StringIO()
            display._buffer_console = Console(
                file=display._buffer, force_terminal=True, color_system=None, width=50
            )
            display.set_wifi_mode("GADNET-SETUP", "pw123")
            display.render()
            output = buf.getvalue()
            assert "URL:" in output
            assert "http://setup.gadnet.lan" in output
            assert "http://192.168.1.1" in output
        finally:
            display.close()


class TestReadPinFile:
    def test_valid_pin_file(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"123456\nabcdef1234567890\n90\n{expires}\n")

        pin, expires_at, validity_secs = read_pin_file(str(pin_file))
        assert pin == "123456"
        assert expires_at > time.time()
        assert validity_secs == 90

    def test_custom_validity(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 120)
        )
        pin_file.write_text(f"654321\nabcdef1234567890\n120\n{expires}\n")

        pin, expires_at, validity_secs = read_pin_file(str(pin_file))
        assert pin == "654321"
        assert validity_secs == 120

    def test_missing_pin_file(self, tmp_path):
        pin, expires_at, validity_secs = read_pin_file(
            str(tmp_path / "nonexistent.txt")
        )
        assert pin is None
        assert expires_at == 0
        assert validity_secs == PIN_DEFAULT_VALIDITY_SECS

    def test_incomplete_pin_file(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        pin_file.write_text("123456\nhash\n")

        pin, expires_at, validity_secs = read_pin_file(str(pin_file))
        assert pin is None


class TestQRGeneration:
    @pytest.fixture
    def display(self, unopenable_tty):
        d = RichBootDisplay(tty_path=unopenable_tty)
        yield d
        d.close()

    def test_qr_generation(self, display):
        from rich.text import Text

        display.set_wifi_mode("TestNet", "TestPass123")
        qr_rich = display._generate_qr_rich()
        if boot_display.qrcode is not None:
            assert isinstance(qr_rich, Text)
            assert len(qr_rich.plain) > 0
        else:
            assert qr_rich is None

    def test_qr_special_characters(self, display):
        from rich.text import Text

        display.set_wifi_mode("Test;Net:", "Pass\\word;123")
        qr_rich = display._generate_qr_rich()
        if boot_display.qrcode is not None:
            assert isinstance(qr_rich, Text)

    def test_qr_rich_has_background_styles(self, display):
        display.set_wifi_mode("TestNet", "TestPass123")
        qr_rich = display._generate_qr_rich()
        if boot_display.qrcode is None:
            pytest.skip("qrcode library not installed")
        assert qr_rich is not None
        plain = qr_rich.plain
        assert "▀" in plain
        style_strs = [str(span.style) for span in qr_rich._spans]
        has_on_white = any("on white" in s for s in style_strs)
        has_on_black = any("on black" in s for s in style_strs)
        assert has_on_white, "QR should have 'on white' background spans"
        assert has_on_black, "QR should have 'on black' background spans"


class TestFifoListener:
    def test_read_messages_without_fd(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        assert fifo._fd is None
        assert fifo.read_messages() == []

    def test_cleanup_without_fd(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo.cleanup()
        assert fifo._fd is None

    def test_close_without_fd(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo.close()
        assert fifo._fd is None

    def test_create_with_mock(self, tmp_path):
        fifo_path = str(tmp_path / "test.fifo")
        fifo = FifoListener(fifo_path=fifo_path)
        if not hasattr(os, "O_NONBLOCK"):
            os.O_NONBLOCK = 0x800  # type: ignore[attr-defined]
        no_group = mock.Mock()
        no_group.getgrnam.side_effect = KeyError("gadnet")
        with mock.patch("os.mkfifo", create=True) as mock_mkfifo, mock.patch(
            "os.open", return_value=42
        ), mock.patch.dict(sys.modules, {"grp": no_group}):
            result = fifo.create()
            assert result is True
            mock_mkfifo.assert_called_once_with(fifo_path, 0o660)
            assert fifo._fd == 42
        fifo._fd = None

    def test_create_fails_on_os_error(self, tmp_path):
        fifo_path = str(tmp_path / "test.fifo")
        fifo = FifoListener(fifo_path=fifo_path)
        with mock.patch(
            "os.mkfifo", side_effect=OSError("permission denied"), create=True
        ):
            result = fifo.create()
            assert result is False


class TestFifoPartialReads:

    def test_partial_read_buffered(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo._fd = 42
        with mock.patch("select.select", return_value=([42], [], [])), mock.patch(
            "os.read", return_value=b"MSG:partial"
        ):
            result = fifo.read_messages()
            assert result == []
            assert fifo._read_buf == "MSG:partial"
        fifo._fd = None

    def test_partial_then_complete(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo._fd = 42
        fifo._read_buf = "MSG:part"
        with mock.patch("select.select", return_value=([42], [], [])), mock.patch(
            "os.read", return_value=b"ial message\n"
        ):
            result = fifo.read_messages()
            assert result == ["MSG:partial message"]
            assert fifo._read_buf == ""
        fifo._fd = None

    def test_multiple_complete_lines(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo._fd = 42
        with mock.patch("select.select", return_value=([42], [], [])), mock.patch(
            "os.read", return_value=b"MSG:line1\nMSG:line2\n"
        ):
            result = fifo.read_messages()
            assert result == ["MSG:line1", "MSG:line2"]
            assert fifo._read_buf == ""
        fifo._fd = None

    def test_complete_lines_with_trailing_partial(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo._fd = 42
        with mock.patch("select.select", return_value=([42], [], [])), mock.patch(
            "os.read", return_value=b"MSG:done\nMSG:parti"
        ):
            result = fifo.read_messages()
            assert result == ["MSG:done"]
            assert fifo._read_buf == "MSG:parti"
        fifo._fd = None

    def test_reopen_clears_buffer(self):
        fifo = FifoListener(fifo_path="/tmp/nonexistent-test-fifo")
        fifo._fd = 42
        fifo._read_buf = "stale partial"
        if not hasattr(os, "O_NONBLOCK"):
            os.O_NONBLOCK = 0x800  # type: ignore[attr-defined]
        with mock.patch("os.close"), mock.patch("os.open", return_value=43):
            fifo._reopen()
            assert fifo._read_buf == ""
            assert fifo._fd == 43
        fifo._fd = None


class TestAdminRegisteredCountdown:
    @pytest.fixture
    def display(self, unopenable_tty):
        d = RichBootDisplay(tty_path=unopenable_tty)
        yield d
        d.close()

    def test_admin_registered_uses_monotonic(self, display):
        before = time.monotonic()
        display.set_admin_registered_mode(countdown_secs=10)
        after = time.monotonic()
        assert before <= display.admin_registered_at <= after

    def test_admin_registered_countdown_renders(self, display):
        display.set_admin_registered_mode(countdown_secs=10)
        display.render()

    def test_admin_registered_countdown_expired(self, display):
        display.set_admin_registered_mode(countdown_secs=0)
        elapsed = time.monotonic() - display.admin_registered_at
        assert elapsed >= display.admin_registered_countdown


class TestPinValidation:
    def test_non_digit_pin_rejected(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"abc123\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin is None

    def test_too_short_pin_rejected(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"12\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin is None

    def test_too_long_pin_rejected(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"123456789\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin is None

    def test_valid_6_digit_pin_accepted(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"654321\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin == "654321"

    def test_valid_6_digit_pin_with_space_accepted(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"123 456\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin == "123 456"

    def test_valid_4_digit_pin_accepted(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"1234\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin == "1234"

    def test_valid_8_digit_pin_accepted(self, tmp_path):
        pin_file = tmp_path / "setup-pin.txt"
        expires = time.strftime(
            "%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 90)
        )
        pin_file.write_text(f"12345678\nhash\n90\n{expires}\n")
        pin, _, _ = read_pin_file(str(pin_file))
        assert pin == "12345678"


class TestNarrowTerminalLayout:
    @pytest.fixture
    def narrow_display(self, unopenable_tty):
        d = RichBootDisplay(tty_path=unopenable_tty)
        buf = io.StringIO()
        d.tty_file = buf
        d._buffer = io.StringIO()
        from rich.console import Console

        d._buffer_console = Console(
            file=d._buffer, force_terminal=True, color_system=None, width=50
        )
        d.console = Console(file=buf, force_terminal=True, color_system=None, width=50)
        yield d, buf
        d.close()

    def test_wifi_stacked_layout_renders(self, narrow_display):
        display, buf = narrow_display
        display.set_wifi_mode("GADNET-SETUP", "password123")
        display.render()
        output = buf.getvalue()
        assert "GADNET-SETUP" in output
        assert "password123" in output


class TestStyleLogLineEdgeCases:
    def test_line_without_timestamp(self):
        result = RichBootDisplay._style_log_line("Simple message", 80)
        assert "Simple message" in result.plain

    def test_line_with_error_no_timestamp(self):
        result = RichBootDisplay._style_log_line("[ERROR] Something broke", 80)
        assert "Something broke" in result.plain

    def test_very_long_line_truncated(self):
        long_line = "A" * 200
        result = RichBootDisplay._style_log_line(long_line, 80)
        assert len(result.plain) <= 80

    def test_empty_line(self):
        result = RichBootDisplay._style_log_line("", 80)
        assert result.plain == ""

    def test_nested_brackets(self):
        result = RichBootDisplay._style_log_line(
            "[2025-01-01 12:00:00 UTC] [INFO] Config [key=value]", 80
        )
        assert "Config [key=value]" in result.plain


class TestDisableConsoleBlanking:
    def test_no_exception_on_failure(self):
        with mock.patch.object(
            boot_display.Path, "write_text", side_effect=OSError
        ), mock.patch("builtins.open", side_effect=OSError):
            disable_console_blanking()


class TestTtySinkRecording:
    def test_records_stdout_sink_when_tty_unopenable(self, tmp_path, unopenable_tty):
        sink = tmp_path / "sink"
        with mock.patch.object(boot_display, "SINK_PATH", str(sink)):
            d = RichBootDisplay(tty_path=unopenable_tty)
            try:
                assert d.tty_file is sys.stdout
                assert sink.read_text().strip() == "stdout"
            finally:
                d.close()

    def test_records_device_sink_when_tty_opens(self, tmp_path):
        sink = tmp_path / "sink"
        faketty = tmp_path / "faketty"
        with mock.patch.object(boot_display, "SINK_PATH", str(sink)):
            d = RichBootDisplay(tty_path=str(faketty))
            try:
                assert d.tty_file is not sys.stdout
                assert sink.read_text().strip() == str(faketty)
            finally:
                d.close()

    def test_unopenable_tty_is_logged_not_silent(self, unopenable_tty):
        with mock.patch.object(boot_display.log, "error") as err:
            d = RichBootDisplay(tty_path=unopenable_tty)
            d.close()
        assert err.called


class TestRenderTtyRecovery:
    @pytest.fixture
    def display(self, tmp_path):
        d = RichBootDisplay(tty_path=str(tmp_path / "faketty"))
        yield d
        d.close()

    def test_reopen_after_consecutive_failures(self, display):
        with mock.patch.object(
            boot_display, "flush_frame", side_effect=OSError(5, "Input/output error")
        ), mock.patch.object(display, "_reopen_tty", return_value=True) as reopen:
            for _ in range(boot_display.TTY_REOPEN_AFTER_FAILURES - 1):
                display.render()
            assert not reopen.called, "re-opened too eagerly"
            display.render()
            assert reopen.call_count == 1
            assert display._tty_write_failures == 0

    def test_failure_counter_resets_after_a_good_frame(self, display):
        with mock.patch.object(
            boot_display, "flush_frame", side_effect=OSError(5, "Input/output error")
        ):
            display.render()
        assert display._tty_write_failures == 1
        display.render()
        assert display._tty_write_failures == 0

    def test_first_failure_logs_error_once(self, display):
        with mock.patch.object(
            boot_display, "flush_frame", side_effect=OSError(5, "Input/output error")
        ), mock.patch.object(boot_display.log, "error") as err, mock.patch.object(
            display, "_reopen_tty", return_value=True
        ):
            for _ in range(boot_display.TTY_REOPEN_AFTER_FAILURES):
                display.render()
        assert err.call_count == 1, "one error per failure burst, not one per frame"

    def test_reopen_rebuilds_both_consoles(self, display, tmp_path):
        with mock.patch.object(boot_display, "SINK_PATH", str(tmp_path / "sink")):
            old_console = display.console
            old_buffer_console = display._buffer_console
            assert display._reopen_tty() is True
            assert display.console is not old_console
            assert display._buffer_console is not old_buffer_console
        display.render()

    def test_failed_reopen_keeps_the_old_handle_usable(self, display, unopenable_tty):
        display.tty_path = unopenable_tty
        assert display._reopen_tty() is False
        assert not display.tty_file.closed
        display.render()

    def test_reopen_failure_is_reported_once_then_quiet(self, display, unopenable_tty):
        display.tty_path = unopenable_tty
        with mock.patch.object(boot_display.log, "error") as err:
            assert display._reopen_tty() is False
            assert display._reopen_tty() is False
            assert display._reopen_tty() is False
        assert err.call_count == 1, "retry cadence must not flood the log"


class TestResolveSetupUrls:
    def test_isolated_custom_hostname_and_port(self, tmp_path):
        conf = tmp_path / "system.conf"
        conf.write_text(
            'export GADNET_HOSTNAME="office.lan"\n'
            'export CAPTIVE_PORTAL_HTTP_PORT="8080"\n'
            'export SETUP_AP_MODE="isolated"\n'
            'export ROUTER_IP="10.10.0.1"\n'
            'export SETUP_AP_IP="192.168.100.1"\n',
            encoding="utf-8",
        )
        setup_url, fallback_url, admin_host = resolve_setup_urls([conf])
        assert setup_url == "http://setup.office.lan:8080"
        assert fallback_url == "http://192.168.100.1:8080"
        assert admin_host == "admin.office.lan"

    def test_bridged_default_port_custom_router_ip(self, tmp_path):
        conf = tmp_path / "system.conf"
        conf.write_text(
            'export GADNET_HOSTNAME="gadnet.lan"\n'
            'export CAPTIVE_PORTAL_HTTP_PORT="80"\n'
            'export SETUP_AP_MODE="bridged"\n'
            'export ROUTER_IP="10.0.0.1"\n'
            'export SETUP_AP_IP="192.168.100.1"\n',
            encoding="utf-8",
        )
        setup_url, fallback_url, admin_host = resolve_setup_urls([conf])
        assert setup_url == "http://setup.gadnet.lan"
        assert fallback_url == "http://10.0.0.1"
        assert admin_host == "admin.gadnet.lan"

    def test_missing_system_conf_uses_defaults(self, tmp_path):
        missing = tmp_path / "does-not-exist.conf"
        setup_url, fallback_url, admin_host = resolve_setup_urls([missing])
        assert setup_url == "http://setup.gadnet.lan"
        assert fallback_url == "http://192.168.1.1"
        assert admin_host == "admin.gadnet.lan"


def test_clock_step_back_does_not_freeze_the_pin(tmp_path, monkeypatch):
    clock = {"mono": 100.0, "wall": 1_700_000_000.0}
    shown: list[str] = []
    display = mock.Mock(mode="wifi", pin_expires_at=0.0, tty_path="/dev/tty1")

    def update_pin(pin, expires_at, validity_secs):
        shown.append(pin)
        display.pin_expires_at = expires_at

    display.update_pin.side_effect = update_pin

    class Fifo:
        reads = 0

        def __init__(self, fifo_path):
            pass

        def create(self):
            return True

        def cleanup(self):
            pass

        def read_messages(self, timeout):
            Fifo.reads += 1
            clock["mono"] += 1.0
            clock["wall"] += 1.0
            if Fifo.reads == 10:
                clock["wall"] -= 3600.0
            if Fifo.reads == 30:
                raise SystemExit
            return []

    monkeypatch.setattr(boot_display.time, "monotonic", lambda: clock["mono"])
    monkeypatch.setattr(boot_display.time, "time", lambda: clock["wall"])
    monkeypatch.setattr(boot_display, "RichBootDisplay", lambda tty_path: display)
    monkeypatch.setattr(boot_display, "FifoListener", Fifo)
    monkeypatch.setattr(boot_display, "disable_console_blanking", lambda: None)
    monkeypatch.setattr(boot_display.signal, "signal", lambda *_: None)
    for name in ("PID_PATH", "ACTIVE_SENTINEL_PATH", "ADMIN_REGISTERED_SENTINEL"):
        monkeypatch.setattr(boot_display, name, str(tmp_path / name))
    monkeypatch.setattr(
        boot_display,
        "read_pin_file",
        lambda: (
            "222 222" if Fifo.reads > 10 else "111 111",
            clock["wall"] + 60,
            90,
        ),
    )
    grp = mock.Mock()
    grp.getgrnam.side_effect = KeyError
    monkeypatch.setitem(sys.modules, "grp", grp)
    monkeypatch.setattr(
        sys, "argv", ["boot-display", "--fifo-path", str(tmp_path / "run" / "fifo")]
    )

    with pytest.raises(SystemExit):
        boot_display.main()

    assert shown[0] == "111 111"
    assert shown[-1] == "222 222"
    assert display.render.call_count > 20

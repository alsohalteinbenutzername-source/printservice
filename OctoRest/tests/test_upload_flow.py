from unittest.mock import Mock, call, patch

import pytest
import requests

from test import OctoPrintClient


def test_printer_connections_only_allow_octopi_local() -> None:
    for url in (
        "http://localhost",
        "http://127.0.0.1",
        "http://octopi.local.evil.example",
        "http://octopi.local:8080",
        "https://octopi.local",
    ):
        with pytest.raises(ValueError):
            OctoPrintClient(url, "api-key")


def test_exact_octopi_local_origin_is_used_for_printer_requests() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    response = Mock()
    response.content = b"{}"
    response.json.return_value = {}

    with patch("test.requests.request", return_value=response) as request:
        assert client.get_printer_info() == {}

    assert request.call_args.args[:2] == ("GET", "http://octopi.local/api/printer")


def test_outbound_printer_requests_do_not_follow_redirects() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    response = Mock()
    response.status_code = 302

    with patch("test.requests.request", return_value=response) as request:
        with pytest.raises(requests.HTTPError, match="must not redirect"):
            client.get_printer_info()

    assert request.call_args.kwargs["allow_redirects"] is False
    response.raise_for_status.assert_not_called()


def test_upload_gcode_posts_to_selected_octoprint_location() -> None:
    response = Mock()
    response.content = b'{"done": true}'
    response.json.return_value = {"done": True}
    client = OctoPrintClient("http://octopi.local", "api-key")

    with patch("test.requests.post", return_value=response) as post:
        result = client.upload_file("local", "part.gcode", b"G28\n")

    assert result == {"done": True}
    post.assert_called_once_with(
        "http://octopi.local/api/files/local",
        headers={"X-Api-Key": "api-key"},
        files={"file": ("part.gcode", b"G28\n")},
        data=None,
        timeout=(15, 180),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_select_and_start_file_uses_octoprint_api_sequence() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    with patch.object(client, "_request", return_value={}) as request:
        result = client.select_and_start_file("local", "part.gcode")

    assert result == {}
    assert request.call_args_list == [
        call(
            "POST",
            "files/local/part.gcode",
            {"command": "select"},
        ),
        call("POST", "job", {"command": "start"}),
    ]


def test_upload_and_start_uploads_pc_file_before_selecting_and_printing() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    response = Mock()
    response.content = b'{"done": true}'
    response.json.return_value = {"done": True, "effectivePrint": True}

    def upload(
        url: str,
        *,
        headers: dict[str, str],
        files: dict[str, tuple[str, bytes]],
        data: dict[str, str] | None,
        timeout: tuple[float, float],
        allow_redirects: bool,
    ) -> Mock:
        assert url == "http://octopi.local/api/files/local"
        assert headers == {"X-Api-Key": "api-key"}
        assert files == {"file": ("part.gcode", b"G28\n")}
        assert data == {"select": "true", "print": "true"}
        assert timeout == (15, 180)
        assert allow_redirects is False
        return response

    with patch("test.requests.post", side_effect=upload) as post, patch.object(
        client,
        "_request",
    ) as request:
        result = client.upload_and_start_file("local", "part.gcode", b"G28\n")

    assert result == {"done": True, "effectivePrint": True}
    post.assert_called_once_with(
        "http://octopi.local/api/files/local",
        headers={"X-Api-Key": "api-key"},
        files={"file": ("part.gcode", b"G28\n")},
        data={"select": "true", "print": "true"},
        timeout=(15, 180),
        allow_redirects=False,
    )
    request.assert_not_called()


def test_upload_and_start_reports_octoprint_refusing_to_print() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    response = Mock()
    response.content = b'{"done": true, "effectivePrint": false}'
    response.json.return_value = {"done": True, "effectivePrint": False}

    with patch("test.requests.post", return_value=response):
        try:
            client.upload_and_start_file("local", "part.gcode", b"G28\n")
        except ValueError as error:
            assert "did not start printing" in str(error)
        else:
            raise AssertionError("an upload rejected for printing was accepted")


def test_get_files_can_list_a_selected_storage_location() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    response = {
        "files": [
            {"name": "part.gcode", "path": "part.gcode", "type": "machinecode"}
        ]
    }

    with patch.object(client, "_request", return_value=response) as request:
        assert client.get_files("local") == response

    request.assert_called_once_with("GET", "files/local")


def test_set_feedrate_sends_m220_speed_override() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")
    with patch.object(client, "_request", return_value={}) as request:
        assert client.set_feedrate(125) == {}

    request.assert_called_once_with(
        "POST",
        "printer/command",
        {"commands": ["M220 S125"]},
    )


def test_set_feedrate_rejects_out_of_range_values() -> None:
    client = OctoPrintClient("http://octopi.local", "api-key")

    for percentage in (0, 301, -1):
        try:
            client.set_feedrate(percentage)
        except ValueError as error:
            assert "between 1 and 300 percent" in str(error)
        else:
            raise AssertionError(f"feedrate {percentage} was accepted")

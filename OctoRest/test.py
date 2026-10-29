from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import requests
from security import normalize_octoprint_url


class OctoPrintClient:
    UPLOAD_EXTENSIONS = (
        ".gcode.gz",
        ".gcode",
        ".gco",
        ".g",
        ".stl",
        ".3mf",
        ".obj",
        ".amf",
    )

    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: float = 15,
    ) -> None:
        self.base_url = normalize_octoprint_url(base_url)
        self.api_key = api_key.strip()
        self.timeout = timeout
        if not self.api_key:
            raise ValueError("OctoPrint API key is required.")

    @staticmethod
    def _normalized_hostname(hostname: str) -> str:
        return hostname.rstrip(".").casefold()

    def _ensure_allowed_url(self, url: str) -> None:
        parsed_url = urlsplit(url)
        hostname = parsed_url.hostname
        if (
            not hostname
            or self._normalized_hostname(hostname) != "octopi.local"
            or parsed_url.scheme != "http"
            or parsed_url.port not in (None, 80)
        ):
            raise ValueError(
                "Printer requests are limited to http://octopi.local."
            )

    def _request(
        self,
        method: str,
        endpoint: str,
        data: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.base_url}/api/{endpoint}"
        self._ensure_allowed_url(url)
        response = requests.request(
            method,
            url,
            headers={"X-Api-Key": self.api_key},
            json=data,
            timeout=self.timeout,
            allow_redirects=False,
        )
        if isinstance(response.status_code, int) and 300 <= response.status_code < 400:
            raise requests.HTTPError(
                "OctoPrint API requests must not redirect.",
                response=response,
            )
        response.raise_for_status()
        return response.json() if response.content else {}

    def get_printer_info(self) -> Any:
        return self._request("GET", "printer")

    def get_job(self) -> Any:
        return self._request("GET", "job")

    def get_files(self, location: str | None = None) -> Any:
        if location is not None:
            normalized_location = location.strip().lower()
            if normalized_location not in {"local", "sdcard"}:
                raise ValueError("File location must be 'local' or 'sdcard'.")
            return self._request("GET", f"files/{normalized_location}")
        return self._request("GET", "files")

    def get_webcam_stream_url(self) -> str:
        settings = self._request("GET", "settings")
        candidates = self._octolapse_webcam_streams(settings)

        webcam = settings.get("webcam") if isinstance(settings, dict) else None
        if isinstance(webcam, dict):
            webcams = webcam.get("webcams")
            default_name = webcam.get("defaultWebcam")
            if isinstance(webcams, list):
                selected = next(
                    (
                        item
                        for item in webcams
                        if isinstance(item, dict)
                        and item.get("name") == default_name
                    ),
                    None,
                )
                providers = [selected] if selected else webcams
                for provider in providers:
                    compat = (
                        provider.get("compat")
                        if isinstance(provider, dict)
                        else None
                    )
                    if isinstance(compat, dict):
                        candidates.append(compat.get("stream"))
            candidates.append(webcam.get("stream"))

        for candidate in candidates:
            if not isinstance(candidate, str) or not candidate.strip():
                continue
            stream_url = self._normalize_webcam_stream(candidate)
            if stream_url:
                try:
                    self._ensure_allowed_url(stream_url)
                except ValueError:
                    # Ignore non-printer hosts and try the next configured
                    # source while keeping the existing SSRF boundary.
                    continue
                return stream_url
        raise ValueError(
            "No webcam stream is configured in OctoPrint or the active "
            "Octolapse camera profile."
        )

    def get_webcam_orientation(self) -> tuple[bool, bool, bool]:
        settings = self._request("GET", "settings")
        webcam = settings.get("webcam") if isinstance(settings, dict) else None
        if not isinstance(webcam, dict):
            return False, False, False

        flip_h = webcam.get("flipH", False)
        flip_v = webcam.get("flipV", False)
        rotate_90 = webcam.get("rotate90", False)
        webcams = webcam.get("webcams")
        default_name = webcam.get("defaultWebcam")
        if isinstance(webcams, list):
            selected = next(
                (
                    item
                    for item in webcams
                    if isinstance(item, dict) and item.get("name") == default_name
                ),
                None,
            )
            if isinstance(selected, dict):
                flip_h = selected.get("flipH", flip_h)
                flip_v = selected.get("flipV", flip_v)
                rotate_90 = selected.get("rotate90", rotate_90)
        return bool(flip_h), bool(flip_v), bool(rotate_90)

    @staticmethod
    def _octolapse_webcam_streams(settings: Any) -> list[Any]:
        """Read the selected Octolapse camera profile from /api/settings."""
        if not isinstance(settings, dict):
            return []

        results: list[Any] = []

        def visit(value: Any) -> None:
            if isinstance(value, dict):
                profiles = value.get("cameras")
                selected_guid = value.get("current_camera_profile_guid")
                if isinstance(profiles, dict) and isinstance(selected_guid, str):
                    profile = profiles.get(selected_guid)
                    if (
                        isinstance(profile, dict)
                        and profile.get("camera_type") == "webcam"
                    ):
                        webcam_settings = profile.get("webcam_settings")
                        if isinstance(webcam_settings, dict):
                            template = webcam_settings.get("stream_template")
                            address = webcam_settings.get("address")
                            if (
                                isinstance(template, str)
                                and isinstance(address, str)
                                and "{camera_address}" in template
                            ):
                                template = template.replace(
                                    "{camera_address}", address
                                )
                            results.append(template)
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)

        visit(settings)
        return results

    def _normalize_webcam_stream(self, stream: str) -> str | None:
        stream = stream.strip()
        parsed = urlsplit(stream)
        if parsed.scheme and parsed.scheme not in ("http", "https"):
            return None

        # Octolapse profiles often use localhost/127.0.0.1 for a webcam
        # attached to OctoPrint. From this app, that host is octopi.local.
        if parsed.hostname and self._normalized_hostname(parsed.hostname) in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            netloc = "octopi.local"
            if parsed.port and parsed.port != 80:
                netloc = f"{netloc}:{parsed.port}"
            stream = parsed._replace(netloc=netloc).geturl()
        elif not parsed.scheme:
            stream = urljoin(f"{self.base_url}/", stream)

        if "{camera_address}" in stream:
            return None
        parsed = urlsplit(stream)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        return stream

    def open_webcam_stream(self) -> requests.Response:
        stream_url = self.get_webcam_stream_url()
        response = requests.get(
            stream_url,
            headers={"X-Api-Key": self.api_key},
            timeout=(5, 60),
            stream=True,
            allow_redirects=False,
        )
        if isinstance(response.status_code, int) and 300 <= response.status_code < 400:
            response.close()
            raise requests.HTTPError(
                "OctoPrint webcam streams must not redirect.",
                response=response,
            )
        try:
            response.raise_for_status()
        except requests.RequestException:
            response.close()
            raise
        return response

    def pause_print(self) -> Any:
        return self._request(
            "POST",
            "job",
            {"command": "pause", "action": "pause"},
        )


    def set_feedrate(self, percentage: float) -> Any:
        if (
            not isinstance(percentage, (int, float))
            or isinstance(percentage, bool)
            or not 1 <= percentage <= 300
        ):
            raise ValueError("Feedrate must be between 1 and 300 percent.")
        return self._request(
            "POST",
            "printer/command",
            {"commands": [f"M220 S{percentage:g}"]},
        )

    def resume_print(self) -> Any:
        return self._request(
            "POST",
            "job",
            {"command": "pause", "action": "resume"},
        )

    def cancel_print(self) -> Any:
        return self._request("POST", "job", {"command": "cancel"})

    def start_print(self) -> Any:
        return self._request("POST", "job", {"command": "start"})

    def select_and_start_file(self, location: str, path: str) -> Any:
        self.select_file(location, path)
        return self.start_print()

    def upload_and_start_file(
        self,
        location: str,
        filename: str,
        content: bytes,
    ) -> Any:
        result = self.upload_file(
            location,
            filename,
            content,
            print_after_upload=True,
        )
        if isinstance(result, dict) and result.get("effectivePrint") is False:
            raise ValueError(
                "OctoPrint received the file but did not start printing. "
                "Check that the printer is connected and operational, and "
                "that no print is already active."
            )
        return result

    def send_gcode(self, commands: str | list[str]) -> Any:
        command_list = (
            [line.strip() for line in commands.splitlines() if line.strip()]
            if isinstance(commands, str)
            else [command.strip() for command in commands if command.strip()]
        )
        if not command_list:
            raise ValueError("Enter at least one G-code command.")
        return self._request(
            "POST",
            "printer/command",
            {"commands": command_list},
        )

    def set_bed_temperature(self, target: float) -> Any:
        self._validate_temperature(target, maximum=150, label="Bed")
        return self._request(
            "POST",
            "printer/bed",
            {"command": "target", "target": target},
        )

    def set_tool_temperature(self, target: float, tool: str = "tool0") -> Any:
        self._validate_temperature(target, maximum=300, label="Tool")
        if not tool.strip():
            raise ValueError("Tool name is required.")
        return self._request(
            "POST",
            "printer/tool",
            {"command": "target", "targets": {tool.strip(): target}},
        )

    @staticmethod
    def _validate_temperature(target: float, maximum: float, label: str) -> None:
        if not 0 <= target <= maximum:
            raise ValueError(f"{label} temperature must be between 0 and {maximum:g}°C.")

    @staticmethod
    def _file_endpoint(location: str, path: str) -> str:
        location = location.strip().lower()
        path = path.strip().replace("\\", "/").strip("/")
        if location not in {"local", "sdcard"}:
            raise ValueError("File location must be 'local' or 'sdcard'.")
        if not path or any(part in {"", ".", ".."} for part in path.split("/")):
            raise ValueError("Enter a valid file path relative to its location.")
        return f"files/{location}/{quote(path, safe='/')}"

    def select_file(self, location: str, path: str) -> Any:
        return self._request(
            "POST",
            self._file_endpoint(location, path),
            {"command": "select"},
        )

    def slice_file(self, location: str, path: str) -> Any:
        return self._request(
            "POST",
            self._file_endpoint(location, path),
            {"command": "slice"},
        )

    def copy_file(self, location: str, path: str, destination: str) -> Any:
        return self._file_command_with_destination(
            "copy", location, path, destination
        )

    def move_file(self, location: str, path: str, destination: str) -> Any:
        return self._file_command_with_destination(
            "move", location, path, destination
        )

    def _file_command_with_destination(
        self,
        command: str,
        location: str,
        path: str,
        destination: str,
    ) -> Any:
        normalized_destination = destination.strip().replace("\\", "/").strip("/")
        if any(part in {"", ".", ".."} for part in normalized_destination.split("/")):
            if normalized_destination:
                raise ValueError("Enter a valid destination folder path.")
        return self._request(
            "POST",
            self._file_endpoint(location, path),
            {"command": command, "destination": normalized_destination},
        )

    def delete_file(self, location: str, path: str) -> Any:
        return self._request(
            "DELETE",
            self._file_endpoint(location, path),
        )

    def upload_file(
        self,
        location: str,
        filename: str,
        content: bytes,
        print_after_upload: bool = False,
    ) -> Any:
        normalized_location = location.strip().lower()
        if normalized_location not in {"local", "sdcard"}:
            raise ValueError("File location must be 'local' or 'sdcard'.")
        if (
            not filename.strip()
            or filename in {".", ".."}
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError("Enter a valid file name.")
        if not filename.casefold().endswith(self.UPLOAD_EXTENSIONS):
            extensions = ", ".join(self.UPLOAD_EXTENSIONS)
            raise ValueError(f"Upload a 3D printer file ({extensions}).")

        form_data = (
            {"select": "true", "print": "true"}
            if print_after_upload
            else None
        )
        url = f"{self.base_url}/api/files/{normalized_location}"
        self._ensure_allowed_url(url)
        response = requests.post(
            url,
            headers={"X-Api-Key": self.api_key},
            files={"file": (filename, content)},
            data=form_data,
            timeout=(self.timeout, max(self.timeout, 180)),
            allow_redirects=False,
        )
        if isinstance(response.status_code, int) and 300 <= response.status_code < 400:
            raise requests.HTTPError(
                "OctoPrint API requests must not redirect.",
                response=response,
            )
        response.raise_for_status()
        return response.json() if response.content else {}

    def restart_print(self) -> Any:
        return self._request("POST", "job", {"command": "restart"})

    def connect(self) -> Any:
        return self._request("POST", "connection", {"command": "connect"})

    def disconnect(self) -> Any:
        return self._request("POST", "connection", {"command": "disconnect"})

    def live_status_update(self) -> dict[str, Any]:
        connection = self._request("GET", "connection")
        current = connection.get("current", {}) if isinstance(connection, dict) else {}
        connection_state = (
            current.get("state") if isinstance(current, dict) else None
        )

        if connection_state not in {"Operational", "Printing", "Paused"}:
            return {"connection": connection, "printer": {}, "job": {}}

        return {
            "connection": connection,
            "printer": self.get_printer_info(),
            "job": self.get_job(),
        }

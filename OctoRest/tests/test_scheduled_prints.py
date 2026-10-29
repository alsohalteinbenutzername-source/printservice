import sqlite3
from time import time
from unittest.mock import Mock, patch

import pytest

from auth_storage import (
    claim_due_scheduled_print,
    create_scheduled_print,
    initialize_auth_storage,
    save_printer,
)
from scheduled_prints import _start_scheduled_print


def test_due_scheduled_upload_uses_saved_printer_and_selected_location(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    scheduled_at = time() + 60
    create_scheduled_print(
        "alice",
        "Workshop",
        "sdcard",
        "part.gcode",
        b"G28\n",
        scheduled_at,
    )
    schedule = claim_due_scheduled_print(now=scheduled_at)
    assert schedule is not None
    client = Mock()

    with patch(
        "scheduled_prints.OctoPrintClient",
        return_value=client,
    ) as factory:
        _start_scheduled_print(schedule)

    factory.assert_called_once()
    assert factory.call_args.args == ("http://octopi.local", "secret")
    client.upload_and_start_file.assert_called_once_with(
        "sdcard",
        "part.gcode",
        b"G28\n",
    )


def test_due_scheduled_upload_fails_if_saved_printer_was_removed(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    scheduled_at = time() + 60
    create_scheduled_print(
        "alice",
        "Workshop",
        "local",
        "part.gcode",
        b"G28\n",
        scheduled_at,
    )
    with sqlite3.connect(tmp_path / "Print-service" / "accounts.sqlite3") as connection:
        connection.execute(
            "DELETE FROM printers WHERE username = ? AND name = ?",
            ("alice", "Workshop"),
        )
    schedule = claim_due_scheduled_print(now=scheduled_at)
    assert schedule is not None

    with pytest.raises(ValueError, match="no longer exists"):
        _start_scheduled_print(schedule)

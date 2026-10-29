import os
import sqlite3
import stat
from time import time

import pytest

from auth_storage import (
    cancel_scheduled_print,
    claim_due_scheduled_print,
    create_scheduled_print,
    delete_printer,
    finish_scheduled_print,
    get_scheduled_prints,
    get_printers,
    initialize_auth_storage,
    mark_interrupted_scheduled_prints,
    save_printer,
)


def test_auth_storage_uses_persistent_data_directory(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))

    secret = initialize_auth_storage()
    database_path = tmp_path / "Print-service" / "accounts.sqlite3"

    assert database_path.is_file()
    assert initialize_auth_storage() == secret
    if os.name != "nt":
        assert stat.S_IMODE(database_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(database_path.stat().st_mode) == 0o600


def test_delete_printer_removes_only_that_users_named_printer(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    assert save_printer("bob", "Workshop", "http://octopi.local", "secret")
    assert save_printer("alice", "Office", "http://octopi.local", "secret")

    assert delete_printer("alice", "Workshop")
    assert not delete_printer("alice", "Workshop")
    assert [printer[0] for printer in get_printers("alice")] == ["Office"]
    assert [printer[0] for printer in get_printers("bob")] == ["Workshop"]


def test_saving_printer_rejects_hosts_other_than_octopi_local(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()

    with pytest.raises(ValueError, match="octopi.local"):
        save_printer("alice", "Unexpected host", "http://127.0.0.1", "secret")

    assert get_printers("alice") == []


def test_scheduled_print_claim_and_completion_persist_status_and_clear_upload(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    scheduled_at = time() + 60
    schedule_id = create_scheduled_print(
        "alice",
        "Workshop",
        "local",
        "part.gcode",
        b"G28\n",
        scheduled_at,
    )

    due_print = claim_due_scheduled_print(now=scheduled_at)

    assert due_print is not None
    assert due_print.id == schedule_id
    assert due_print.username == "alice"
    assert due_print.content == b"G28\n"
    assert due_print.status == "running"
    assert finish_scheduled_print(schedule_id, succeeded=True)
    completed = get_scheduled_prints("alice")[0]
    assert completed.status == "completed"
    assert completed.content is None


def test_scheduled_print_cancellation_is_owner_scoped_and_pending_only(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    schedule_id = create_scheduled_print(
        "alice",
        "Workshop",
        "local",
        "part.gcode",
        b"G28\n",
        time() + 3600,
    )

    assert not cancel_scheduled_print("bob", schedule_id)
    assert cancel_scheduled_print("alice", schedule_id)
    assert not cancel_scheduled_print("alice", schedule_id)
    assert get_scheduled_prints("alice")[0].status == "cancelled"


def test_scheduled_print_requires_a_saved_non_test_printer(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Simulation", "", "", test_mode=True)

    try:
        create_scheduled_print(
            "alice",
            "Simulation",
            "local",
            "part.gcode",
            b"G28\n",
            time() + 3600,
        )
    except ValueError as error:
        assert "saved, non-test printers" in str(error)
    else:
        raise AssertionError("a test printer was accepted for scheduling")


def test_removing_printer_cancels_its_pending_schedules(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    schedule_id = create_scheduled_print(
        "alice",
        "Workshop",
        "local",
        "part.gcode",
        b"G28\n",
        time() + 3600,
    )

    assert delete_printer("alice", "Workshop")
    scheduled_print = get_scheduled_prints("alice")[0]
    assert scheduled_print.id == schedule_id
    assert scheduled_print.status == "cancelled"
    assert scheduled_print.error == "Printer was removed."


def test_overdue_scheduled_prints_are_marked_missed_not_started(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    scheduled_at = time() + 3600
    schedule_id = create_scheduled_print(
        "alice",
        "Workshop",
        "local",
        "part.gcode",
        b"G28\n",
        scheduled_at,
    )

    assert claim_due_scheduled_print(now=scheduled_at + 301) is None
    scheduled_print = get_scheduled_prints("alice")[0]
    assert scheduled_print.id == schedule_id
    assert scheduled_print.status == "missed"
    assert scheduled_print.error == "The app was unavailable at the scheduled time."


def test_interrupted_scheduled_print_is_failed_and_upload_is_cleared(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    initialize_auth_storage()
    assert save_printer("alice", "Workshop", "http://octopi.local", "secret")
    scheduled_at = time() + 60
    schedule_id = create_scheduled_print(
        "alice",
        "Workshop",
        "local",
        "part.gcode",
        b"G28\n",
        scheduled_at,
    )
    assert claim_due_scheduled_print(now=scheduled_at) is not None

    assert mark_interrupted_scheduled_prints() == 1
    scheduled_print = get_scheduled_prints("alice")[0]
    assert scheduled_print.id == schedule_id
    assert scheduled_print.status == "failed"
    assert scheduled_print.content is None
    assert "Check the printer" in (scheduled_print.error or "")

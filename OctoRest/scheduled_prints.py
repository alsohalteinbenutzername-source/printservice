import asyncio
import logging
import sqlite3

from auth_storage import (
    ScheduledPrint,
    claim_due_scheduled_print,
    finish_scheduled_print,
    get_printers,
    mark_interrupted_scheduled_prints,
)
from test import OctoPrintClient


logger = logging.getLogger(__name__)


def _start_scheduled_print(schedule: ScheduledPrint) -> None:
    if schedule.content is None:
        raise ValueError("The scheduled upload is missing.")

    saved_printers = get_printers(schedule.username)
    printer = next(
        (printer for printer in saved_printers if printer[0] == schedule.printer_name),
        None,
    )
    if printer is None:
        raise ValueError("The selected printer no longer exists.")
    _, base_url, api_key, test_mode = printer
    if test_mode:
        raise ValueError("Cannot run scheduled prints in printer test mode.")

    client = OctoPrintClient(base_url, api_key)
    client.upload_and_start_file(
        schedule.location,
        schedule.filename,
        schedule.content,
    )
async def run_scheduled_print_worker() -> None:
    interrupted = mark_interrupted_scheduled_prints()
    if interrupted:
        logger.warning("Marked %d interrupted scheduled print(s) as failed.", interrupted)

    while True:
        try:
            schedule = await asyncio.to_thread(claim_due_scheduled_print)
        except sqlite3.Error:
            logger.exception("Could not check the scheduled print queue.")
            await asyncio.sleep(5)
            continue
        if schedule is None:
            await asyncio.sleep(1)
            continue

        try:
            await asyncio.to_thread(_start_scheduled_print, schedule)
        except (ValueError, sqlite3.Error) as error:
            logger.exception(
                "Scheduled print %s failed for user %s.",
                schedule.id,
                schedule.username,
            )
            succeeded = False
            message = str(error)
        else:
            succeeded = True
            message = None

        try:
            updated = await asyncio.to_thread(
                finish_scheduled_print,
                schedule.id,
                succeeded=succeeded,
                error=message,
            )
        except sqlite3.Error:
            logger.exception("Could not record the result of scheduled print %s.", schedule.id)
            continue
        if not updated:
            logger.error("Scheduled print %s result could not be recorded.", schedule.id)

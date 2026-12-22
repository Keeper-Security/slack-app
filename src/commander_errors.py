# -*- coding: utf-8 -*-
"""
Shared Commander Service Mode error helpers.
"""

import re
from typing import Any, Dict, Optional

from .logger import logger


COMMAND_NOT_ALLOWED = "command_not_allowed"
COMMANDER_UNAUTHORIZED = "commander_unauthorized"
COMMANDER_SUBMIT_FAILED = "commander_submit_failed"


COMMAND_NOT_ALLOWED_MESSAGE = (
    "Commander rejected the command (HTTP 403).\n\n"
    "This usually means some newly added command is not registered in the Slack app "
    "Commander Service Mode allowlist. Please re-run `slack-app-setup` in "
    "Keeper Commander to generate a new YAML configuration, update the "
    "Commander Service Mode configuration for this app instance, and restart "
    "the app."
)


def submit_error(status_code: int) -> Dict[str, Any]:
    """
    Return a structured error payload for a failed executecommand-async submit.
    """
    if status_code == 403:
        return {
            "success": False,
            "error_code": COMMAND_NOT_ALLOWED,
            "error": COMMAND_NOT_ALLOWED_MESSAGE,
        }

    if status_code == 401:
        return {
            "success": False,
            "error_code": COMMANDER_UNAUTHORIZED,
            "error": (
                "Commander rejected the request (HTTP 401). Please verify the "
                "Commander Service Mode credentials and restart the app."
            ),
        }

    return {
        "success": False,
        "error_code": COMMANDER_SUBMIT_FAILED,
        "error": f"Failed to submit command: HTTP {status_code}",
    }


_COMMAND_VERB = re.compile(r"[a-z][a-z0-9-]{0,40}")


def command_verb(command: Optional[str]) -> str:
    """
    Return only the Commander command name (e.g. "record-add") for logging.

    The rest of a command line can hold record field values such as passwords, so it is
    never logged.
    """
    verb = (command or "").strip().split(" ", 1)[0]
    return verb if _COMMAND_VERB.fullmatch(verb) else "command"


def log_submit_warning(status_code: int, command_name: Optional[str] = None) -> None:
    """
    Log an admin-friendly message for read-only paths that keep returning their
    existing fallback values ([] / None / False) to avoid behavior changes.
    """
    prefix = (
        f"Commander rejected {command_name} command"
        if command_name
        else "Commander rejected command"
    )

    if status_code == 403:
        logger.error("%s: %s", prefix, COMMAND_NOT_ALLOWED_MESSAGE.replace("\n\n", " "))
        return

    if status_code == 401:
        logger.error(
            "%s: HTTP 401. Verify Commander Service Mode credentials and restart the app.",
            prefix,
        )
        return

    logger.error("%s: HTTP %s", prefix, status_code)

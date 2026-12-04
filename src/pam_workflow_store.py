# -*- coding: utf-8 -*-
#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2022 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

"""
Persisted state for KeeperPAM Workflow approval DMs.
"""

import copy
import json
import os
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .logger import logger


DEFAULT_STATE_PATH = Path.home() / '.keeper' / 'pam_workflow_state.json'

STATE_PATH_ENV = 'PAM_WORKFLOW_STATE_PATH'
"""Overrides the state file location (e.g. a dedicated mounted volume)."""

DOCKER_LOGS_DIR = Path('/app/logs')
"""Mounted from the host (``./logs:/app/logs``) by the compose file that
Commander's ``slack-app-setup`` generates, so it survives container updates.
The container's home directory does not."""


def _state_path() -> Path:
    """
    Where to keep the state file:
    1. ``PAM_WORKFLOW_STATE_PATH``, if set;
    2. in Docker, ``/app/logs/state/`` (its own folder, apart from the log files);
    3. otherwise ``~/.keeper/`` (local runs).
    """
    override = (os.environ.get(STATE_PATH_ENV) or '').strip()
    if override:
        return Path(override).expanduser()
    if DOCKER_LOGS_DIR.is_dir():
        return DOCKER_LOGS_DIR / 'state' / 'pam_workflow_state.json'
    return DEFAULT_STATE_PATH

STATUS_PENDING = 'pending'
STATUS_APPROVED = 'approved'
STATUS_DENIED = 'denied'
STATUS_RESOLVED_ELSEWHERE = 'resolved_elsewhere'

FINAL_STATUSES = (STATUS_APPROVED, STATUS_DENIED, STATUS_RESOLVED_ELSEWHERE)

RESOLVED_RETENTION_DAYS = 7


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class PAMWorkflowStore:
    """Thread-safe JSON file store, keyed by ``flow_uid``."""

    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path else _state_path()
        self._lock = threading.Lock()
        self._entries: Dict[str, Dict[str, Any]] = self._load()
        logger.info(f"PAM workflow state file: {self.path} ({len(self._entries)} tracked request(s))")

    # -- persistence --------------------------------------------------

    def _load(self) -> Dict[str, Dict[str, Any]]:
        try:
            if self.path.exists():
                with open(self.path, 'r') as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception as e:
            logger.warning(f"Could not load PAM workflow state from {self.path}: {e}")
        return {}

    def _save(self) -> None:
        """Write atomically (temp file + rename). Caller must hold the lock."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(dir=str(self.path.parent), prefix='.pam_workflow_state.')
            with os.fdopen(fd, 'w') as f:
                json.dump(self._entries, f, indent=2)
            os.replace(tmp_path, self.path)
        except Exception as e:
            logger.error(f"Could not save PAM workflow state to {self.path}: {e}")

    # -- reads ----------------------------------------------------------

    def get(self, flow_uid: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._entries.get(flow_uid)
            return copy.deepcopy(entry) if entry else None

    def flow_uids(self) -> List[str]:
        with self._lock:
            return list(self._entries.keys())

    # -- writes ---------------------------------------------------------

    def upsert(self, flow_uid: str, **fields: Any) -> Dict[str, Any]:
        """Create the entry if needed and set the given fields."""
        with self._lock:
            entry = self._entries.setdefault(flow_uid, {
                'flow_uid': flow_uid,
                'status': STATUS_PENDING,
                'approver_messages': [],
                'requester_notified': False,
                'created_at': _now_iso(),
            })
            entry.update(fields)
            entry['updated_at'] = _now_iso()
            self._save()
            return copy.deepcopy(entry)

    def add_message(self, flow_uid: str, user_id: str, channel: str, ts: str) -> None:
        """Record an approver DM so it can be updated later."""
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None:
                return
            entry.setdefault('approver_messages', []).append(
                {'user_id': user_id, 'channel': channel, 'ts': ts}
            )
            self._save()


    def mark_awaiting_confirmation(self, flow_uid: str, reason: Optional[str] = None) -> None:
        """
        The Slack decision was sent to Commander but its result did not arrive
        in time. The decision is kept; the poller confirms it once the request
        leaves the pending list, or rolls it back if it stays pending.
        """
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None:
                return
            entry['awaiting_confirmation'] = time.time()
            if reason:
                entry['decision_reason'] = reason
            self._save()

    def clear_awaiting_confirmation(self, flow_uid: str) -> None:
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None:
                return
            entry.pop('awaiting_confirmation', None)
            self._save()

    def mark_decided(self, flow_uid: str, status: str, by: Optional[str]) -> bool:
        """
        Set the final decision. Returns ``False`` if the request was already
        decided, so only the first decision counts.
        """
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None or entry.get('status') in FINAL_STATUSES:
                return False
            entry['status'] = status
            entry.pop('awaiting_confirmation', None)
            entry['decided_by'] = by
            entry['decided_at'] = _now_iso()
            self._save()
            return True

    def mark_resolved_elsewhere(self, flow_uid: str) -> bool:
        """
        Replace the caller's in-flight Slack decision with "resolved in Keeper"
        in one step, so no other approver can claim the request in between.
        Returns ``False`` if it was already marked.
        """
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None or entry.get('status') == STATUS_RESOLVED_ELSEWHERE:
                return False
            entry['status'] = STATUS_RESOLVED_ELSEWHERE
            for key in ('awaiting_confirmation', 'decision_reason'):
                entry.pop(key, None)
            entry['decided_by'] = None
            entry['decided_at'] = _now_iso()
            self._save()
            return True

    def rollback_decision(self, flow_uid: str) -> None:
        """Undo ``mark_decided`` when the Commander call failed."""
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None:
                return
            entry['status'] = STATUS_PENDING
            for key in ('decided_by', 'decided_at', 'awaiting_confirmation', 'decision_reason'):
                entry.pop(key, None)
            self._save()

    def set_approvers(self, flow_uid: str, approvers: List[str]) -> bool:
        """
        Replace the approvers allowed to act on a pending request (kept in
        step with Keeper on each poll). Returns ``True`` if the list changed.
        """
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None or entry.get('status') != STATUS_PENDING:
                return False
            if sorted(entry.get('approvers') or []) == sorted(approvers):
                return False
            entry['approvers'] = list(approvers)
            entry['updated_at'] = _now_iso()
            self._save()
            return True

    def set_requester_slack_id(self, flow_uid: str, user_id: str) -> None:
        """Save a requester Slack match found after the request was first DM'd."""
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None:
                return
            entry['requester_slack_id'] = user_id
            self._save()

    def mark_requester_notified(self, flow_uid: str) -> None:
        with self._lock:
            entry = self._entries.get(flow_uid)
            if entry is None:
                return
            entry['requester_notified'] = True
            self._save()

    def prune(self, active_flow_uids: Iterable[str]) -> None:
        """Drop resolved entries that are no longer pending and older than the retention period."""
        active = set(active_flow_uids)
        cutoff = datetime.now(timezone.utc) - timedelta(days=RESOLVED_RETENTION_DAYS)
        with self._lock:
            removed = []
            for flow_uid, entry in list(self._entries.items()):
                if flow_uid in active or entry.get('status') not in FINAL_STATUSES:
                    continue
                try:
                    decided_at = datetime.fromisoformat(entry.get('decided_at') or entry.get('updated_at'))
                except (TypeError, ValueError):
                    decided_at = None
                if decided_at is None or decided_at < cutoff:
                    removed.append(flow_uid)
                    del self._entries[flow_uid]
            if removed:
                logger.debug(f"Pruned {len(removed)} resolved PAM workflow request(s)")
                self._save()


_store: Optional[PAMWorkflowStore] = None
_store_lock = threading.Lock()


def get_pam_workflow_store() -> PAMWorkflowStore:
    """Return the shared store instance."""
    global _store
    with _store_lock:
        if _store is None:
            _store = PAMWorkflowStore()
        return _store

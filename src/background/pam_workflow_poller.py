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

"""Background polling for KeeperPAM Workflow requests; DMs each approver."""

import threading
import time
from datetime import datetime, timezone
from typing import Dict, Optional

from ..logger import logger
from ..views import _get_vault_deep_link
from ..pam_workflow_store import (
    STATUS_PENDING,
    STATUS_RESOLVED_ELSEWHERE,
    get_pam_workflow_store,
)

# Retry delay for requests whose approvers could not be reached.
NOTIFY_RETRY_SEC = 600

# A Slack decision that timed out in Commander is rolled back if the request
# is still pending after this long.
CONFIRM_TIMEOUT_SEC = 600


def lookup_slack_user_id(slack_client, email: str, cache: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Map an email to a Slack user ID (``users.lookupByEmail``)."""
    if not email:
        return None
    email = email.lower()
    if cache is not None and email in cache:
        return cache[email]
    try:
        response = slack_client.users_lookupByEmail(email=email)
        user_id = response.get('user', {}).get('id')
    except Exception as e:
        logger.debug(f"No Slack user for {email}: {e}")
        return None
    if user_id and cache is not None:
        cache[email] = user_id
    return user_id


class PAMWorkflowPoller:
    def __init__(self, slack_client, keeper_client, config, interval=120):
        self.slack_client = slack_client
        self.keeper_client = keeper_client
        self.config = config
        self.interval = interval
        self.store = get_pam_workflow_store()
        self.service_account_email: Optional[str] = None
        self._slack_ids: Dict[str, str] = {}
        self.running = False
        self.thread = None

    def start(self):
        """Start the background polling thread."""
        if self.running:
            logger.warning("PAM workflow poller already running")
            return

        self.service_account_email = (
            self.config.workflow_approval.service_account_email
            or self.keeper_client.get_service_account_email()
        )
        if self.service_account_email:
            logger.info(f"PAM workflow: service account {self.service_account_email} excluded from approver DMs")
        else:
            logger.warning(
                "PAM workflow: could not resolve the service account email; set "
                "workflow_approval.service_account_email to exclude it from approver DMs"
            )

        self.running = True
        self.thread = threading.Thread(target=self._poll_loop, daemon=True)
        self.thread.start()
        logger.ok(f"PAM workflow poller started (interval: {self.interval}s)")

    def stop(self):
        """Stop the background polling thread."""
        if not self.running:
            return
        self.running = False
        if self.thread:
            self.thread.join(timeout=5)
        logger.info("PAM workflow poller stopped")

    def _poll_loop(self):
        """Main polling loop."""
        consecutive_errors = 0
        max_errors = 3

        while self.running:
            try:
                self._check_requests()
                consecutive_errors = 0
            except Exception as e:
                consecutive_errors += 1
                logger.error(f"PAM workflow polling error ({consecutive_errors}/{max_errors}): {e}", exc_info=True)
                if consecutive_errors >= max_errors:
                    logger.warning("PAM workflow polling stopped (feature may not be available or configured)")
                    self.running = False
                    break

            time.sleep(self.interval)

    def _check_requests(self):
        """DM approvers for new requests, then sync requests that left the pending list."""
        pending = self.keeper_client.get_pending_pam_workflow_requests()

        # None means API failure/timeout - keep state as is
        if pending is None:
            logger.debug("PAM workflow pending failed/timed out, keeping state intact")
            return

        current = {req['flow_uid']: req for req in pending}

        for flow_uid, request in current.items():
            entry = self.store.get(flow_uid)
            if entry and entry.get('awaiting_confirmation'):
                self._check_awaiting(entry)
                continue
            if entry and (entry.get('approver_messages') or entry.get('status') != STATUS_PENDING):
                continue
            if entry and time.time() - entry.get('last_notify_attempt', 0) < NOTIFY_RETRY_SEC:
                continue
            try:
                self._notify_approvers(request)
            except Exception as e:
                logger.error(f"Failed to notify approvers for PAM workflow request {flow_uid}: {e}", exc_info=True)

        for flow_uid in self.store.flow_uids():
            if flow_uid not in current:
                self._resolve_outside_slack(flow_uid)

        self.store.prune(current.keys())

    def _notify_approvers(self, request: Dict):
        """Store the request and DM each of its individual approvers."""
        flow_uid = request['flow_uid']
        # Approvers come from ``pam workflow pending --include-approvers``; the
        # workflow config only adds display details (duration, MFA, check-out).
        wf_config = self.keeper_client.get_pam_workflow_config(request['record_uid']) or {}
        if not wf_config:
            logger.warning(f"PAM workflow {flow_uid}: could not read workflow config for {request['record_uid']}; "
                           f"continuing without access details")

        requester_email = request['requested_by'].lower()
        excluded = {requester_email}
        if self.service_account_email:
            excluded.add(self.service_account_email)
        # Escalation approvers are only notified once the request has escalated.
        approvers = [
            a['email'] for a in request.get('approvers', [])
            if a['email'] not in excluded and (not a.get('escalation') or request.get('escalated'))
        ]

        entry = self.store.upsert(
            flow_uid,
            requester_email=requester_email,
            requester_slack_id=lookup_slack_user_id(self.slack_client, requester_email, self._slack_ids),
            record_uid=request['record_uid'],
            record_name=request['record_name'],
            reason=request.get('reason'),
            ticket=request.get('ticket'),
            escalated=request.get('escalated', False),
            approvals_needed=request.get('approvals_needed') or wf_config.get('approvals_needed', 1),
            vault_link=_get_vault_deep_link("record", request['record_uid'], self.keeper_client.server_domain),
            access_duration=wf_config.get('access_duration') or request.get('duration'),
            timer_starts=wf_config.get('timer_starts'),
            checkout_required=wf_config.get('checkout_required', False),
            mfa_required=wf_config.get('mfa_required', False),
            approvers=approvers,
            last_notify_attempt=time.time(),
        )

        if not approvers:
            logger.warning(f"PAM workflow {flow_uid}: no individual approvers to notify for {request['record_name']}")
            return

        sent = 0
        for email in approvers:
            user_id = lookup_slack_user_id(self.slack_client, email, self._slack_ids)
            if not user_id:
                logger.warning(f"PAM workflow {flow_uid}: approver {email} has no Slack account; skipped")
                continue
            from ..views import post_pam_workflow_approval_dm
            channel, ts = post_pam_workflow_approval_dm(self.slack_client, user_id, entry)
            if channel and ts:
                self.store.add_message(flow_uid, user_id, channel, ts)
                sent += 1

        if sent:
            logger.info(
                f"PAM workflow {flow_uid}: request from {requester_email} for "
                f"{request['record_name']} sent to {sent}/{len(approvers)} approver(s)"
            )
        else:
            logger.error(f"PAM workflow {flow_uid}: no approver could be reached in Slack; will retry")

    def _check_awaiting(self, entry: Dict):
        """
        A Slack decision timed out in Commander and the request is still
        pending: roll it back if it stays pending for too long.
        """
        if time.time() - float(entry['awaiting_confirmation']) >= CONFIRM_TIMEOUT_SEC:
            from ..handlers.pam_workflow_approvals import rollback_awaiting_decision
            rollback_awaiting_decision(self.slack_client, entry['flow_uid'])

    def _resolve_outside_slack(self, flow_uid: str):
        """
        A stored request is no longer pending in Keeper. If Slack didn't record
        the final decision, it was resolved in Keeper (approved, denied, cancelled
        or completed by other approvers).
        """
        entry = self.store.get(flow_uid)
        if entry and entry.get('awaiting_confirmation') and entry.get('status') != STATUS_PENDING:
            # The Slack decision timed out in Commander but has now been applied.
            from ..handlers.pam_workflow_approvals import confirm_awaiting_decision
            confirm_awaiting_decision(self.slack_client, self.keeper_client, flow_uid)
            return
        if not entry or entry.get('status') != STATUS_PENDING:
            return

        from ..views import update_pam_workflow_cards, send_pam_workflow_result_dm

        status, outcome = STATUS_RESOLVED_ELSEWHERE, 'resolved_elsewhere'
        card_status = (
            "Resolved in Keeper (approved, denied or cancelled outside Slack) · "
            f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
        )

        if not self.store.mark_decided(flow_uid, status, None):
            return
        entry = self.store.get(flow_uid)
        update_pam_workflow_cards(self.slack_client, entry, status=card_status)
        if not entry.get('requester_notified'):
            if send_pam_workflow_result_dm(
                self.slack_client, entry, outcome,
                server_domain=self.keeper_client.server_domain,
            ):
                self.store.mark_requester_notified(flow_uid)
        logger.info(f"PAM workflow {flow_uid}: no longer pending; marked {status}")

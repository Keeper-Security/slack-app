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
from typing import Dict, List, Optional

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

        # The service account is an approver on every workflow; it is found via
        # `whoami` and excluded from approver DMs and from Slack authorization.
        email = self.keeper_client.get_service_account_email()
        self.service_account_email = email.strip().lower() if email else None
        if self.service_account_email:
            logger.info(f"PAM workflow: service account {self.service_account_email} excluded from approver DMs")
        else:
            logger.warning(
                "PAM workflow: could not resolve the service account email via `whoami`; "
                "make sure `whoami` is an allowed Service Mode command"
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

        # Each request is handled on its own: one bad entry must not stop the
        # poller (three failed polls in a row would stop it until a restart).
        for flow_uid, request in current.items():
            try:
                self._check_pending_request(flow_uid, request)
            except Exception as e:
                logger.error(f"PAM workflow {flow_uid}: error while processing pending request: {e}", exc_info=True)

        for flow_uid in self.store.flow_uids():
            if flow_uid not in current:
                try:
                    self._resolve_outside_slack(flow_uid)
                except Exception as e:
                    logger.error(f"PAM workflow {flow_uid}: error while syncing resolved request: {e}", exc_info=True)

        self.store.prune(current.keys())

    def _check_pending_request(self, flow_uid: str, request: Dict):
        entry = self.store.get(flow_uid)
        if entry and entry.get('awaiting_confirmation'):
            self._check_awaiting(entry)
        elif entry and (entry.get('approver_messages') or entry.get('status') != STATUS_PENDING):
            self._refresh_approvers(entry, request)
        elif entry and time.time() - entry.get('last_notify_attempt', 0) < NOTIFY_RETRY_SEC:
            return
        else:
            self._notify_approvers(request)

    def _eligible_approvers(self, request: Dict) -> List[str]:
        """
        Approver emails who may act on the request in Slack: the requester and
        the service account are excluded, and escalation approvers only count
        once the request has escalated.
        """
        excluded = {str(request.get('requested_by') or '').lower()}
        if self.service_account_email:
            excluded.add(self.service_account_email)
        return [
            a['email'] for a in request.get('approvers', [])
            if a['email'] not in excluded and (not a.get('escalation') or request.get('escalated'))
        ]

    def _refresh_approvers(self, entry: Dict, request: Dict):
        """
        Keep who may approve/deny in Slack in step with Keeper, so an approver
        removed in Keeper loses access on the next poll. Slack approvals run as
        the service account, so Keeper itself would not block them.
        """
        if entry.get('status') != STATUS_PENDING:
            return
        flow_uid = entry['flow_uid']

        # The request escalated after the first DMs: show it on the cards.
        escalated_now = bool(request.get('escalated')) and not entry.get('escalated')
        if escalated_now:
            entry = self.store.upsert(flow_uid, escalated=True)
            from ..views import update_pam_workflow_cards
            update_pam_workflow_cards(self.slack_client, entry)
            logger.info(f"PAM workflow {flow_uid}: request escalated")

        approvers = self._eligible_approvers(request)
        if not approvers:
            # An empty list is more likely a glitch than every approver being
            # removed; keep the current list rather than lock everyone out.
            logger.debug(f"PAM workflow {flow_uid}: Keeper returned no approvers; keeping current list")
            return
        previous = set(entry.get('approvers') or [])
        changed = self.store.set_approvers(flow_uid, approvers)
        if changed:
            removed = sorted(previous - set(approvers))
            added = sorted(set(approvers) - previous)
            logger.info(
                f"PAM workflow {flow_uid}: approvers updated from Keeper"
                + (f"; removed {', '.join(removed)}" if removed else "")
                + (f"; added {', '.join(added)}" if added else "")
            )

        # DM approvers who have no card yet: escalation approvers, approvers
        # added in Keeper, or whose first DM failed. Retries are throttled.
        retry_due = time.time() - entry.get('last_notify_attempt', 0) >= NOTIFY_RETRY_SEC
        if changed or escalated_now or retry_due:
            self._dm_missing_approvers(flow_uid)

    def _dm_missing_approvers(self, flow_uid: str):
        entry = self.store.upsert(flow_uid, last_notify_attempt=time.time())
        have_card = {m.get('user_id') for m in entry.get('approver_messages') or []}
        missing = []
        for email in entry.get('approvers') or []:
            user_id = lookup_slack_user_id(self.slack_client, email, self._slack_ids)
            if user_id and user_id not in have_card:
                missing.append(email)
        if missing:
            sent = self._dm_approvers(flow_uid, entry, missing)
            logger.info(f"PAM workflow {flow_uid}: sent to {sent}/{len(missing)} approver(s) without a card")

    def _dm_approvers(self, flow_uid: str, entry: Dict, emails: List[str]) -> int:
        """DM the approval card to each email's Slack user. Returns the number sent."""
        from ..views import post_pam_workflow_approval_dm
        sent = 0
        for email in emails:
            user_id = lookup_slack_user_id(self.slack_client, email, self._slack_ids)
            if not user_id:
                logger.warning(f"PAM workflow {flow_uid}: approver {email} has no Slack account; skipped")
                continue
            channel, ts = post_pam_workflow_approval_dm(self.slack_client, user_id, entry)
            if channel and ts:
                self.store.add_message(flow_uid, user_id, channel, ts)
                sent += 1
        return sent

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
        approvers = self._eligible_approvers(request)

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

        sent = self._dm_approvers(flow_uid, entry, approvers)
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

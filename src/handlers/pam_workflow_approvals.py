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

"""Handlers for KeeperPAM Workflow Approve/Deny actions in approver DMs."""

import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from ..logger import logger
from ..pam_workflow_store import (
    STATUS_APPROVED,
    STATUS_DENIED,
    STATUS_RESOLVED_ELSEWHERE,
    FINAL_STATUSES,
    get_pam_workflow_store,
)
from ..utils import get_user_email_from_slack, sanitize_slack_text, send_error_dm
from ..views import (
    PAM_WORKFLOW_DISABLED_TEXT,
    build_pam_workflow_deny_modal,
    build_pam_workflow_deny_reason,
    build_pam_workflow_processing_modal,
    build_pam_workflow_resolved_modal,
    send_pam_workflow_result_dm,
    update_pam_workflow_cards,
)


def _now_text() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')


def _request_context(entry: Dict[str, Any]) -> str:
    """One line naming the request, so a reply is clear even far below its card."""
    from ..views import _pam_workflow_time
    record = sanitize_slack_text(str(entry.get('record_name') or entry.get('record_uid') or 'PAM access request'))
    return (
        f"*{record}* · Request ID `{entry.get('flow_uid', '')}` · "
        f"requested {_pam_workflow_time(entry.get('created_at'))}"
    )


def _ephemeral(client, body: Dict[str, Any], text: str) -> None:
    """
    Reply only to the clicking user, in the DM the card lives in. The reply
    names the request, because it appears at the bottom of the DM, which may
    be far from the (older) card that was clicked.
    """
    user_id = body["user"]["id"]
    channel_id = (
        (body.get("channel") or {}).get("id")
        or (body.get("container") or {}).get("channel_id")
    )
    try:
        flow_uid = json.loads(body["actions"][0]["value"])["flow_uid"]
        entry = get_pam_workflow_store().get(flow_uid)
    except (KeyError, IndexError, TypeError, ValueError):
        entry = None
    if entry:
        text = f"{_request_context(entry)}\n{text}"
    try:
        if channel_id:
            client.chat_postEphemeral(channel=channel_id, user=user_id, text=text)
        else:
            send_error_dm(client, user_id, "PAM Workflow", text)
    except Exception as e:
        logger.warning(f"Could not send PAM workflow ephemeral to {user_id}: {e}")


AWAITING_TEXT = (
    ":hourglass_flowing_sand: Keeper is taking longer than usual to respond. Your decision was "
    "submitted; the request cards will update once Keeper confirms it."
)


def _approved_status(approver_id: str) -> str:
    return f"Approved by <@{approver_id}> · {_now_text()}"


def multi_approval_text(approvals_needed: int) -> str:
    return (
        f":information_source: This request needs {approvals_needed} approvals, so it must be "
        "approved in the Keeper Vault, where each approval is recorded under the approver's own "
        "account. You can still deny it from Slack."
    )


def _denied_status(approver_id: str, reason: Optional[str]) -> str:
    status = f"Denied by <@{approver_id}> · {_now_text()}"
    if reason:
        status += f"\n*Reason:* {sanitize_slack_text(' '.join(reason.split()))}"
    return status


def _awaiting_status(approver_id: str, decision: str) -> str:
    return f":hourglass_flowing_sand: {decision} by <@{approver_id}> · waiting for Keeper to confirm"


def confirm_awaiting_decision(client, keeper_client, flow_uid: str) -> None:
    """
    Poller: a decision that timed out in Commander has left the pending list,
    so it was applied. Finish it as if Commander had answered in time.
    """
    store = get_pam_workflow_store()
    entry = store.get(flow_uid)
    if not entry or not entry.get('awaiting_confirmation'):
        return
    store.clear_awaiting_confirmation(flow_uid)
    by = entry.get('decided_by')
    if entry.get('status') == STATUS_APPROVED:
        _finish(client, keeper_client, flow_uid, card_status=_approved_status(by), outcome='approved')
        logger.info(f"PAM workflow {flow_uid}: Slack approval by {by} confirmed by Keeper")
    elif entry.get('status') == STATUS_DENIED:
        reason = entry.get('decision_reason')
        _finish(client, keeper_client, flow_uid, card_status=_denied_status(by, reason),
                outcome='denied', reason=reason)
        logger.info(f"PAM workflow {flow_uid}: Slack denial by {by} confirmed by Keeper")


def rollback_awaiting_decision(client, flow_uid: str) -> None:
    """
    Poller: a decision that timed out in Commander is still not reflected in
    Keeper, so it was not applied. Restore the buttons and tell the approver.
    """
    store = get_pam_workflow_store()
    entry = store.get(flow_uid)
    if not entry or not entry.get('awaiting_confirmation'):
        return
    by = entry.get('decided_by')
    store.rollback_decision(flow_uid)
    update_pam_workflow_cards(client, store.get(flow_uid))
    logger.warning(f"PAM workflow {flow_uid}: Slack decision by {by} was not confirmed by Keeper; rolled back")
    if by:
        send_error_dm(
            client, by, "PAM Workflow Decision Not Applied",
            f"Keeper did not confirm your decision on the access request for "
            f"*{entry.get('record_name')}*. The request is still pending; please try again.\n\n"
            f"*Request ID:* `{flow_uid}`",
        )


ALREADY_PROCESSED_TEXT = (
    ":warning: This request was already processed in Keeper, so it can no longer be approved or denied."
)


def _maybe_processed_text(action: str, result: Dict[str, Any]) -> str:
    error = sanitize_slack_text(str(result.get('error') or 'Unknown error'))
    return (
        f":warning: The {action} was not applied. Keeper reported: {error}\n"
        "If the request was already processed in Keeper, this card will update shortly; "
        "otherwise, please try again."
    )


def _undo_decision(client, flow_uid: str) -> None:
    """The Commander call did not apply: release the decision and restore the buttons."""
    store = get_pam_workflow_store()
    store.rollback_decision(flow_uid)
    entry = store.get(flow_uid)
    if entry:
        update_pam_workflow_cards(client, entry)


def _final_card_status(entry: Dict[str, Any]) -> str:
    """Card status line for a decided request, from what the store recorded."""
    try:
        when = datetime.fromisoformat(entry['decided_at']).strftime('%Y-%m-%d %H:%M UTC')
    except (KeyError, TypeError, ValueError):
        when = _now_text()
    by = entry.get('decided_by')
    if entry.get('status') == STATUS_APPROVED and by:
        return f"Approved by <@{by}> · {when}"
    if entry.get('status') == STATUS_DENIED and by:
        return f"Denied by <@{by}> · {when}"
    return f"Resolved in Keeper (approved, denied or cancelled outside Slack) · {when}"


def _refresh_stale_card(client, entry: Dict[str, Any], user_id: str) -> None:
    """
    The user clicked a card whose request was already decided (its card was
    not updated, e.g. an older DM). Show the final status on their card so
    the buttons go away.
    """
    if entry.get('status') in FINAL_STATUSES and not entry.get('awaiting_confirmation'):
        update_pam_workflow_cards(client, entry, status=_final_card_status(entry), only_user_id=user_id)


def _decided_text(entry: Dict[str, Any]) -> str:
    by = entry.get('decided_by')
    who = f" by <@{by}>" if by else ""
    if entry.get('awaiting_confirmation'):
        return f"A decision{who} was already submitted and is waiting for Keeper to confirm it."
    if entry.get('status') == STATUS_APPROVED:
        return f"This request was already approved{who}."
    if entry.get('status') == STATUS_DENIED:
        return f"This request was already denied{who}."
    return "This request was already resolved in Keeper."


def _show_processing(client, flow_uid: str, approver_id: str, action: str) -> None:
    """Loader on every approver's card while Commander processes the decision."""
    entry = get_pam_workflow_store().get(flow_uid)
    if entry:
        update_pam_workflow_cards(
            client, entry,
            status=f":hourglass_flowing_sand: {action} request... (by <@{approver_id}>)",
        )


def pam_workflow_deny_ack_view(body: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool]:
    """
    Deny modal submitted: return ``(view, proceed)`` for the ``ack``.

    If the request was already decided (often by the poller while the modal
    was open), the view shows that and ``proceed`` is ``False``. Otherwise the
    view is the loader and the denial goes ahead. Only reads local state, so
    it is fast enough to run before ``ack``.
    """
    try:
        flow_uid = json.loads(body["view"]["private_metadata"])["flow_uid"]
    except (KeyError, TypeError, ValueError):
        return None, True
    entry = get_pam_workflow_store().get(flow_uid)
    if entry is None:
        return build_pam_workflow_resolved_modal(
            flow_uid, "PAM access request",
            "This request is no longer tracked, so no action was taken. Please check the Keeper Vault.",
        ), False
    if entry.get('status') not in FINAL_STATUSES and not entry.get('awaiting_confirmation'):
        return build_pam_workflow_processing_modal(entry.get('record_name') or ''), True
    if entry.get('status') == STATUS_RESOLVED_ELSEWHERE:
        message = (
            "This request was already resolved in Keeper (approved, denied or "
            "cancelled outside Slack), so no action was taken."
        )
    else:
        message = f"{_decided_text(entry)} No action was taken."
    return build_pam_workflow_resolved_modal(flow_uid, entry.get('record_name') or '', message), False


def _authorize(entry: Optional[Dict[str, Any]], approver_email: str) -> Optional[str]:
    """Return an error message if this user may not act on the request."""
    if entry is None:
        return "This PAM workflow request is no longer tracked. Please check the Keeper Vault."
    email = (approver_email or '').lower()
    if email and email == (entry.get('requester_email') or '').lower():
        return (
            ":no_entry_sign: You cannot approve or deny your own request. "
            "Another approver must review it."
        )
    if email not in (entry.get('approvers') or []):
        return (
            ":no_entry_sign: You are not an approver for this PAM record, "
            "so you cannot approve or deny this request."
        )
    return None


def _audit(flow_uid: str, entry: Dict[str, Any], decision: str, approver_email: str, reason: Optional[str] = None) -> None:
    reason_text = " ".join(str(reason).split()) if reason else ""
    logger.info(
        f"PAM workflow {decision} [flow_uid={flow_uid}]: record {entry.get('record_name')} "
        f"(UID: {entry.get('record_uid')}), requester {entry.get('requester_email')}, "
        f"{decision} via Slack by {approver_email}"
        + (f', reason "{reason_text}"' if reason_text else "")
    )


def _finish(client, keeper_client, flow_uid: str, card_status: str, outcome: str, reason: Optional[str] = None) -> None:
    """Update every approver's card and notify the requester."""
    store = get_pam_workflow_store()
    entry = store.get(flow_uid)
    if not entry:
        return
    update_pam_workflow_cards(client, entry, status=card_status)
    if not entry.get('requester_notified'):
        if send_pam_workflow_result_dm(
            client, entry, outcome, reason=reason,
            server_domain=keeper_client.server_domain,
        ):
            store.mark_requester_notified(flow_uid)


def _resolved_elsewhere(client, keeper_client, flow_uid: str) -> None:
    """Commander says the flow is no longer actionable: it was resolved in Keeper."""
    store = get_pam_workflow_store()
    if store.mark_resolved_elsewhere(flow_uid):
        _finish(
            client, keeper_client, flow_uid,
            card_status=f"Resolved in Keeper (outside Slack) · {_now_text()}",
            outcome='resolved_elsewhere',
        )


def handle_approve_pam_workflow(body: Dict[str, Any], client, config, keeper_client):
    """Approve button on a PAM workflow DM."""
    if not config.workflow_approval.enabled:
        _ephemeral(client, body, PAM_WORKFLOW_DISABLED_TEXT)
        return

    store = get_pam_workflow_store()
    flow_uid = json.loads(body["actions"][0]["value"])["flow_uid"]
    approver_id = body["user"]["id"]
    approver_email = get_user_email_from_slack(client, approver_id)
    entry = store.get(flow_uid)

    error = _authorize(entry, approver_email)
    if error:
        _ephemeral(client, body, error)
        return
    if entry.get('status') in FINAL_STATUSES:
        _refresh_stale_card(client, entry, approver_id)
        _ephemeral(client, body, _decided_text(entry))
        return

    approvals_needed = int(entry.get('approvals_needed') or 1)
    if approvals_needed > 1:
        # Slack approvals are made by the service account, so Keeper would count
        # them as one approver (and the same person could approve again in the
        # Vault). Multi-approval requests must be approved in the Vault.
        _ephemeral(client, body, multi_approval_text(approvals_needed))
        return

    if not store.mark_decided(flow_uid, STATUS_APPROVED, approver_id):
        latest = store.get(flow_uid) or {}
        if latest:
            _refresh_stale_card(client, latest, approver_id)
        _ephemeral(client, body, _decided_text(latest))
        return

    _show_processing(client, flow_uid, approver_id, "Approving")
    result = keeper_client.approve_pam_workflow_request(flow_uid)
    if result.get('success'):
        _finish(client, keeper_client, flow_uid, card_status=_approved_status(approver_id), outcome='approved')
        _audit(flow_uid, entry, "approved", approver_email)
    elif result.get('timed_out'):
        store.mark_awaiting_confirmation(flow_uid)
        update_pam_workflow_cards(client, store.get(flow_uid), status=_awaiting_status(approver_id, "Approved"))
        _audit(flow_uid, entry, "approved (awaiting Keeper confirmation)", approver_email)
        _ephemeral(client, body, AWAITING_TEXT)
    elif result.get('already_processed'):
        _resolved_elsewhere(client, keeper_client, flow_uid)
        _ephemeral(client, body, ALREADY_PROCESSED_TEXT)
    elif result.get('maybe_processed'):
        _undo_decision(client, flow_uid)
        _ephemeral(client, body, _maybe_processed_text("approval", result))
    else:
        _undo_decision(client, flow_uid)
        _ephemeral(client, body, f":warning: Approval failed: {sanitize_slack_text(str(result.get('error') or 'Unknown error'))}")


def handle_deny_pam_workflow(body: Dict[str, Any], client, config, keeper_client):
    """Deny button on a PAM workflow DM: opens the optional-reason modal."""
    if not config.workflow_approval.enabled:
        _ephemeral(client, body, PAM_WORKFLOW_DISABLED_TEXT)
        return

    store = get_pam_workflow_store()
    flow_uid = json.loads(body["actions"][0]["value"])["flow_uid"]
    entry = store.get(flow_uid)

    # Open the modal first: trigger_id expires after 3 seconds. Authorization
    # is checked again when the modal is submitted.
    if entry and entry.get('status') not in FINAL_STATUSES:
        try:
            client.views_open(
                trigger_id=body["trigger_id"],
                view=build_pam_workflow_deny_modal(flow_uid, entry.get('record_name') or ''),
            )
            return
        except Exception as e:
            logger.error(f"Could not open PAM workflow deny modal for {flow_uid}: {e}")

    approver_email = get_user_email_from_slack(client, body["user"]["id"])
    error = _authorize(entry, approver_email)
    if error:
        _ephemeral(client, body, error)
    elif entry.get('status') in FINAL_STATUSES:
        _refresh_stale_card(client, entry, body["user"]["id"])
        _ephemeral(client, body, _decided_text(entry))
    else:
        _ephemeral(client, body, ":warning: Could not open the deny dialog. Please try again.")


def _deny_result(client, view_id: Optional[str], approver_id: str, flow_uid: str,
                 record_name: str, title: str, message: str, icon: str) -> None:
    """
    Replace the deny modal's loader with the outcome. Falls back to a DM if
    the modal is gone (closed by the approver) or cannot be updated.
    """
    if view_id:
        try:
            client.views_update(
                view_id=view_id,
                view=build_pam_workflow_resolved_modal(flow_uid, record_name, message, title=title, icon=icon),
            )
            return
        except Exception as e:
            logger.debug(f"Could not update PAM workflow deny modal for {flow_uid}: {e}")
    send_error_dm(client, approver_id, title, f"{message}\n\n*Request ID:* `{flow_uid}`")


def handle_pam_workflow_deny_submit(body: Dict[str, Any], client, config, keeper_client):
    """
    Deny modal submitted. The modal already shows the loader (see
    ``pam_workflow_deny_ack_view``); the outcome replaces it in place.
    """
    approver_id = body["user"]["id"]
    view_id = (body.get("view") or {}).get("id")
    flow_uid = json.loads(body["view"]["private_metadata"])["flow_uid"]
    store = get_pam_workflow_store()
    record_name = (store.get(flow_uid) or {}).get('record_name') or 'PAM Workflow access request'

    def show(title: str, message: str, icon: str = ":warning:") -> None:
        _deny_result(client, view_id, approver_id, flow_uid, record_name, title, message, icon)

    if not config.workflow_approval.enabled:
        show("PAM Workflow", PAM_WORKFLOW_DISABLED_TEXT, icon="")
        return

    values = body["view"]["state"]["values"]
    selected = (
        ((values.get("deny_reason_select", {}).get("deny_reason_select_input", {}) or {})
         .get("selected_option") or {}).get("value")
    )
    details = (values.get("deny_reason", {}).get("deny_reason_input", {}) or {}).get("value")
    reason = build_pam_workflow_deny_reason(selected, details)

    approver_email = get_user_email_from_slack(client, approver_id)
    entry = store.get(flow_uid)
    error = _authorize(entry, approver_email)
    if error:
        show("Cannot Deny Request", error, icon="")
        return

    if not store.mark_decided(flow_uid, STATUS_DENIED, approver_id):
        show("Request Already Resolved", _decided_text(store.get(flow_uid) or {}), icon=":information_source:")
        return

    _show_processing(client, flow_uid, approver_id, "Denying")
    result = keeper_client.deny_pam_workflow_request(flow_uid, reason=reason)
    if result.get('success'):
        _finish(client, keeper_client, flow_uid, card_status=_denied_status(approver_id, reason),
                outcome='denied', reason=reason)
        _audit(flow_uid, entry, "denied", approver_email, reason)
        message = "The request was denied and the requester has been notified."
        if reason:
            message += f"\n*Reason:* {sanitize_slack_text(reason)}"
        show("Request Denied", message, icon=":white_check_mark:")
    elif result.get('timed_out'):
        store.mark_awaiting_confirmation(flow_uid, reason=reason)
        update_pam_workflow_cards(client, store.get(flow_uid), status=_awaiting_status(approver_id, "Denied"))
        _audit(flow_uid, entry, "denied (awaiting Keeper confirmation)", approver_email, reason)
        show("Waiting for Keeper", AWAITING_TEXT, icon="")
    elif result.get('already_processed'):
        _resolved_elsewhere(client, keeper_client, flow_uid)
        show("Request Already Resolved", ALREADY_PROCESSED_TEXT, icon="")
    elif result.get('maybe_processed'):
        _undo_decision(client, flow_uid)
        show("Deny Not Applied", _maybe_processed_text("denial", result), icon="")
    else:
        _undo_decision(client, flow_uid)
        show("Deny Failed", f"{sanitize_slack_text(str(result.get('error') or 'Unknown error'))}\nThe request is still pending; please try again.")

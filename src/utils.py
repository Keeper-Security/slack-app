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

"""Utility functions for Keeper Slack Integration."""

import os
import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .logger import logger


def _collapse_for_log(value: Any, default: str = "N/A") -> str:
    """Return a single-line representation for audit log fields."""
    if value is None:
        return default
    text = " ".join(str(value).split())
    return text or default


def format_approval_audit_log(
    *,
    approval_id: str,
    request_type: str,
    identifier: str,
    requester_email: str,
    approver_email: str,
    permission: str,
    duration_text: str,
    rotate_on_expire: bool = False,
    is_pam: bool = False,
) -> str:
    """Format Keeper approval audit details"""
    request_type_text = _collapse_for_log(request_type).replace("_", " ")
    action = (
        "Created one-time share"
        if request_type == "one_time_share"
        else f"Granted {request_type_text} access"
    )

    permission_label = format_permission_name(_collapse_for_log(permission, ""))

    details = [
        f"Approval {_collapse_for_log(approval_id)}: {action}",
        f"(UID: {_collapse_for_log(identifier)})",
        f"for user {_collapse_for_log(requester_email)}",
        f"approved by {_collapse_for_log(approver_email)}",
        f"with {permission_label} permission",
        f"for {_collapse_for_log(duration_text)}",
    ]

    if is_pam and rotate_on_expire:
        details.append("auto-rotate enabled")

    return ", ".join(details)


def is_pam_record_type(record_type: str) -> bool:
    """True if the record type is a PAM record (pamUser, pamMachine, etc.)."""
    return bool(record_type) and 'pam' in record_type.lower()


def is_pam_user_record_type(record_type: str) -> bool:
    """True only for the pamUser record type (rotation flow target)."""
    return bool(record_type) and record_type.strip().lower() == 'pamuser'


def results_contain_pam_record(results) -> bool:
    """True if any search result is a PAM record type."""
    if not results:
        return False
    for item in results:
        if isinstance(item, dict):
            record_type = item.get('record_type', '')
        else:
            record_type = getattr(item, 'record_type', '')
        if is_pam_record_type(record_type):
            return True
    return False


def extract_rotate_on_expire_from_approval(state, message_blocks) -> bool:
    """Read the PAM rotate checkbox on an approval channel message."""
    if state and state.get('values', {}).get('pam_rotate_actions', {}).get('pam_rotate_checkbox'):
        selected = state['values']['pam_rotate_actions']['pam_rotate_checkbox'].get(
            'selected_options', []
        )
        return any(o.get('value') == 'rotate_on_expire' for o in selected)

    for block in message_blocks or []:
        if block.get('block_id') != 'pam_rotate_actions':
            continue
        for element in block.get('elements', []):
            if element.get('action_id') != 'pam_rotate_checkbox':
                continue
            initial = element.get('initial_options', [])
            return any(o.get('value') == 'rotate_on_expire' for o in initial)
    return False


def extract_rotate_on_expire_from_modal(values: dict) -> bool:
    """Read the PAM rotate checkbox from a search modal submission."""
    block = values.get('pam_rotate_block', {}).get('pam_rotate_checkbox', {})
    if not block:
        return False
    selected = block.get('selected_options', [])
    return any(o.get('value') == 'rotate_on_expire' for o in selected)


def is_running_in_docker() -> bool:
    """
    Check if the application is running inside a Docker container.
    """
    # Check for Docker-specific files
    if os.path.exists('/.dockerenv'):
        return True
    
    # Check cgroup (Linux containers)
    try:
        with open('/proc/1/cgroup', 'r') as f:
            return 'docker' in f.read()
    except Exception:
        pass
    
    return False


def is_running_in_kubernetes() -> bool:
    """
    Check if the application is running inside a Kubernetes pod.
    """
    return bool(os.environ.get('KUBERNETES_SERVICE_HOST')) or os.path.exists(
        '/var/run/secrets/kubernetes.io/serviceaccount'
    )


def fix_service_url_for_docker(service_url: str) -> str:
    """
    Replace localhost with 'commander-slack' service name in Docker/Kubernetes environments.
    This ensures Docker containers can communicate with each other.
    """
    if not service_url:
        return service_url
    
    # Only apply fix if running in Docker or Kubernetes
    if not (is_running_in_docker() or is_running_in_kubernetes()):
        return service_url
    
    # Check if localhost or 127.0.0.1 is in the URL
    if 'localhost' in service_url.lower() or '127.0.0.1' in service_url:
        # Replace localhost/127.0.0.1 with commander-slack
        service_url = service_url.replace('localhost', 'commander-slack')
        service_url = service_url.replace('127.0.0.1', 'commander-slack')
    
    return service_url


def generate_approval_id() -> str:
    """
    Generate a unique approval request ID.
    """
    date_part = datetime.now().strftime('%Y%m%d')
    random_part = str(uuid.uuid4())[:5]
    return f"APR-{date_part}-{random_part}"


def is_valid_uid(identifier: str) -> bool:
    """
    Check if a string is a valid Keeper UID format.
    """
    # Remove Slack markdown formatting that might have been applied
    cleaned = identifier.strip('*_~`')
    
    # If cleaning changed the string, log it (helps debug formatting issues)
    if cleaned != identifier:
        print(f"[INFO] Stripped Slack formatting from UID: '{identifier}' → '{cleaned}'")
    
    # Keeper UIDs are typically 22 chars, but allow 20-24 for flexibility
    # Valid characters: letters, numbers, -, _
    uid_pattern = r'^[A-Za-z0-9_-]{20,24}$'
    return bool(re.match(uid_pattern, cleaned))


def is_record_owner_error(error_message: str) -> bool:
    """Check if error is due to user being the record owner."""
    error_lower = error_message.lower()
    return (
        "cannot grant access to record owner" in error_lower or
        "already owns this record" in error_lower
    )


def is_permission_conflict_error(error_message: str) -> bool:
    """
    Check if the error is a permission conflict that requires manual revocation.
    These errors should not update the approval card state.
    """
    error_lower = error_message.lower()
    conflict_indicators = [
        "already has temporary access",
        "already has existing permissions",
        "conflicts with the selected permission level",
        "first remove the user's existing access",
        "first revoke the user's existing access"
    ]
    return any(indicator in error_lower for indicator in conflict_indicators)


def parse_command_text(text: str) -> Tuple[str, str]:
    """
    Parse slash command text into identifier and justification.
    """
    text = text.strip()
    
    if not text:
        return "", ""
    
    identifier = ""
    justification = ""
    
    if text.startswith('"'):
        # Find closing quote
        end_quote = text.find('"', 1)
        if end_quote != -1:
            identifier = text[1:end_quote]
            justification = text[end_quote + 1:].strip()
    elif text.startswith("'"):
        # Check for quoted identifier (single quotes)
        end_quote = text.find("'", 1)
        if end_quote != -1:
            identifier = text[1:end_quote]
            justification = text[end_quote + 1:].strip()
    else:
        # No quotes - split on first whitespace
        parts = text.split(None, 1)
        identifier = parts[0] if parts else ""
        justification = parts[1] if len(parts) > 1 else ""
    
    # Clean Slack markdown formatting from identifier (*, _, ~, `)
    # This prevents issues where Slack auto-formats UIDs
    # Apply cleaning in ALL cases (quoted and unquoted) for consistent behavior
    if identifier:
        cleaned_identifier = identifier.strip('*_~`')
        if cleaned_identifier != identifier:
            print(f"[INFO] Cleaned identifier: '{identifier}' → '{cleaned_identifier}'")
        identifier = cleaned_identifier
    
    return identifier, justification


def format_timestamp(dt: Optional[datetime] = None) -> str:
    """
    Format a datetime for display in Slack.
    """
    if dt is None:
        dt = datetime.now()
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def format_slack_local_time(dt: datetime) -> str:
    """
    Format a datetime as a Slack ``<!date^…>`` token so each viewer sees the
    value rendered in their own timezone and date/time preferences.
    """
    unix_ts = int(dt.timestamp())
    fallback = dt.strftime('%Y-%m-%d %H:%M:%S')
    return f"<!date^{unix_ts}^{{date_short_pretty}} at {{time}}|{fallback}>"


def truncate_text(text: str, max_length: int = 100) -> str:
    """
    Truncate text to maximum length with ellipsis.
    """
    if len(text) <= max_length:
        return text
    return text[:max_length - 3] + "..."


def sanitize_slack_text(text: str) -> str:
    """
    Sanitize text for safe display in Slack.
    Escapes special characters and sanitizes hyperlinks.
    """
    # Escape special Slack characters
    replacements = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
    }
    
    for char, escape in replacements.items():
        text = text.replace(char, escape)
    
    return text


def sanitize_hyperlinks(text: str) -> str:
    """
    Sanitize hyperlinks in text to prevent URL injection attacks.
    Removes colons and forward slashes that could create clickable URLs in Slack.
    """
    if not text:
        return text
    
    # Remove colons and forward slashes to prevent URL injection
    # These characters can create clickable hyperlinks in Slack
    sanitized = text.replace(':', '')
    sanitized = sanitized.replace('/', '')
    sanitized = sanitized.replace('//', '')  # Remove double slashes
    
    return sanitized

# Maximum allowed length for user input fields
MAX_JUSTIFICATION_LENGTH = 500
MAX_IDENTIFIER_LENGTH = 200


def sanitize_command_input(text: str) -> str:
    """
    Sanitize user input to prevent command injection and URL injection.
    Removes shell special characters and URL characters that could be used for injection attacks.
    Note: Quotes are kept as-is for display; shell escaping is handled at command execution.
    """
    if not text:
        return text
    
    # Characters that could be used for injection
    # Note: '/' is intentionally NOT included - it's needed for searching records with paths
    dangerous_chars = [';', '|', '&', '$', '`', '(', ')', '{', '}', '[', ']', 
                       '!', '\\', '\n', '\r', '\x00', ':']
    
    sanitized = text
    for char in dangerous_chars:
        sanitized = sanitized.replace(char, '')
    
    return sanitized.strip()


def sanitize_slack_mentions(text: str) -> str:
    """
    Prevents @here, @channel, @everyone spam attacks.
    """
    if not text:
        return text
    
    import re
    
    # Remove @here, @channel, @everyone
    patterns = [
        r'<!here\|?[^>]*>\s*',    # Slack formatted mention
        r'<!channel\|?[^>]*>\s*',
        r'<!everyone\|?[^>]*>\s*', 
        r'@here\s*',              # Plain text mention
        r'@channel\s*', 
        r'@everyone\s*',
    ]
    
    sanitized = text
    for pattern in patterns:
        sanitized = re.sub(pattern, '', sanitized, flags=re.IGNORECASE)
    
    return sanitized.strip()


def validate_input_length(text: str, max_length: int, field_name: str = "Input") -> Tuple[bool, str]:
    """
    Validate that input text doesn't exceed maximum length.
    """
    if not text:
        return True, ""
    
    if len(text) > max_length:
        return False, f"{field_name} is too long. Maximum {max_length} characters allowed (you have {len(text)})."
    
    return True, ""


def sanitize_user_input(text: str, max_length: int = MAX_JUSTIFICATION_LENGTH) -> Tuple[str, bool, str]:
    """
    Apply all input sanitization and validation.
    """
    if not text:
        return text, True, ""
    
    # Check length first
    is_valid, error_msg = validate_input_length(text, max_length)
    if not is_valid:
        return text, False, error_msg
    
    # Apply sanitizations
    sanitized = sanitize_slack_mentions(text)
    sanitized = sanitize_command_input(sanitized)
    
    return sanitized, True, ""


def format_permission_name(permission: str) -> str:
    """
    Format permission level for display.
    """
    mappings = {
        # Record permissions
        'view_only': 'View Only',
        'can_edit': 'Can Edit',
        'can_share': 'Can Share',
        'edit_and_share': 'Edit and Share',
        'change_owner': 'Change Owner',
        # Folder permissions
        'no_permissions': 'No User Permissions',
        'manage_users': 'Can Manage Users',
        'manage_records': 'Can Manage Records',
        'manage_all': 'Can Manage Records and Users'
    }
    return mappings.get(permission, permission.replace('_', ' ').title())


def parse_duration_to_seconds(duration_str: str) -> Optional[int]:
    """
    Convert duration string to seconds.
    """
    if duration_str == "permanent":
        return None
    
    mapping = {
        '5m': 300,
        '10m': 600,
        '30m': 1800,
        '1h': 3600,
        '4h': 14400,
        '8h': 28800,
        '24h': 86400,
        '7d': 604800,
        '30d': 2592000,
        '90d': 7776000,
    }
    return mapping.get(duration_str, 300)  # Default: 5 minutes


def format_duration(duration_str: str) -> str:
    """
    Format duration string for display.
    """
    mapping = {
        '5m': '5 minutes',
        '10m': '10 minutes',
        '30m': '30 minutes',
        '1h': '1 hour',
        '4h': '4 hours',
        '8h': '8 hours',
        '24h': '24 hours',
        '7d': '7 days',
        '30d': '30 days',
        '90d': '90 days',
        'permanent': 'No Expiration',
    }
    return mapping.get(duration_str, '5 minutes')


def get_duration_options(exclude_permanent: bool = False) -> list:
    """
    Get standard duration options for Slack dropdown.

    """
    options = [
        {"text": {"type": "plain_text", "text": "5 minutes"},  "value": "5m"},
        {"text": {"type": "plain_text", "text": "10 minutes"}, "value": "10m"},
        {"text": {"type": "plain_text", "text": "30 minutes"}, "value": "30m"},
        {"text": {"type": "plain_text", "text": "1 hour"},     "value": "1h"},
        {"text": {"type": "plain_text", "text": "4 hours"},    "value": "4h"},
        {"text": {"type": "plain_text", "text": "8 hours"},    "value": "8h"},
        {"text": {"type": "plain_text", "text": "24 hours"},   "value": "24h"},
        {"text": {"type": "plain_text", "text": "7 days"},     "value": "7d"},
        {"text": {"type": "plain_text", "text": "30 days"},    "value": "30d"},
        {"text": {"type": "plain_text", "text": "No Expiration"}, "value": "permanent"},
    ]
    if exclude_permanent:
        return [o for o in options if o["value"] != "permanent"]
    return options


def get_user_email_from_slack(client, user_id: str) -> str:
    """
    Get the user's email from Slack API.
    Falls back to placeholder format if email cannot be retrieved.
    
    Args:
        client: Slack WebClient instance
        user_id: Slack user ID (e.g., U09SC2S46GN)
        
    Returns:
        User's email address or placeholder format
    """
    try:
        user_info = client.users_info(user=user_id)
        if user_info.get('ok') and user_info.get('user'):
            email = user_info['user'].get('profile', {}).get('email')
            if email:
                print(f"[INFO] Resolved Slack user {user_id} to email: {email}")
                return email
        print(f"[WARN] Could not get email for Slack user {user_id}, using placeholder")
        return f"{user_id}@slack.user"
    except Exception as e:
        print(f"[ERROR] Error fetching user email from Slack: {e}")
        return f"{user_id}@slack.user"


def resolve_approval_channel(config, keeper_client, client, requester_user_id: str) -> str:
    """
    Resolve which Slack channel an approval request should be posted to.
    """
    default_channel = config.slack.approvals_channel_id
    try:
        mc = config.multichannel_approver
        if not mc.enabled or not mc.teams:
            return default_channel

        email = get_user_email_from_slack(client, requester_user_id)
        teams = keeper_client.get_user_teams(email)
        for team_name in teams:
            channel = mc.teams.get(team_name)
            if channel:
                logger.info(
                    f"Multi-channel routing: {email} -> team '{team_name}' -> {channel}"
                )
                return channel

        logger.info(
            f"Multi-channel routing: no mapped team for {email}; "
            f"using default channel {default_channel}"
        )
        return default_channel
    except Exception as e:
        logger.error(f"Error resolving approval channel: {e}; using default channel")
        return default_channel


def send_dm(client, user_id: str, text: str, blocks: Optional[list] = None) -> bool:
    """
    Send a direct message to a Slack user.
    
    Args:
        client: Slack WebClient instance
        user_id: Slack user ID
        text: Message text (fallback if blocks fail)
        blocks: Optional Block Kit blocks for rich formatting
        
    Returns:
        True if message sent successfully, False otherwise
    """
    try:
        dm_response = client.conversations_open(users=[user_id])
        dm_channel_id = dm_response["channel"]["id"]
        
        if blocks:
            client.chat_postMessage(
                channel=dm_channel_id,
                text=text,
                blocks=blocks
            )
        else:
            client.chat_postMessage(
                channel=dm_channel_id,
                text=text
            )
        
        print(f"[INFO] DM sent to user {user_id}")
        return True
        
    except Exception as e:
        print(f"[ERROR] Failed to send DM to {user_id}: {e}")
        return False


def send_error_dm(client, user_id: str, title: str, message: str) -> bool:
    """
    Send an error message DM with standardized formatting.
    
    Args:
        client: Slack WebClient instance
        user_id: Slack user ID
        title: Error title (e.g., "Record Not Found")
        message: Detailed error message
        
    Returns:
        True if sent successfully, False otherwise
    """
    formatted_text = f"*{title}*\n\n{message}"
    return send_dm(client, user_id, formatted_text)


def notify_commander_unauthorized_or_forbidden(
    client,
    user_id: str,
    error: Dict[str, Any],
    context_lines: Optional[List[str]] = None,
) -> str:
    """
    DM the user about a Commander HTTP 401/403 (or generic submit) error and
    return the friendly message suitable for an in-modal banner.

    Args:
        client: Slack WebClient instance
        user_id: Slack user ID to DM
        error: structured error dict from ``commander_errors.submit_error``;
               must contain ``error_code`` and ``error`` keys.
        context_lines: optional markdown lines appended to the DM body to give
                       the admin extra context (e.g. ``"*Search query:* `foo`"``).

    Returns:
        The user-visible error message string (use this as ``error_banner`` for
        the modal so the in-app banner matches the DM exactly).
    """
    from .commander_errors import COMMAND_NOT_ALLOWED, COMMANDER_UNAUTHORIZED

    error_code = error.get("error_code")
    error_msg = error.get("error", "Commander rejected the command.")

    if error_code == COMMAND_NOT_ALLOWED:
        title = "Commander Command Not Allowed"
    elif error_code == COMMANDER_UNAUTHORIZED:
        title = "Commander Authentication Failed"
    else:
        title = "Commander Command Failed"

    message = error_msg
    if context_lines:
        message = f"{error_msg}\n\n" + "\n".join(context_lines)

    send_error_dm(client=client, user_id=user_id, title=title, message=message)
    return error_msg


def send_success_dm(client, user_id: str, title: str, message: str, **kwargs) -> bool:
    """
    Send a success message DM with standardized formatting.
    
    Args:
        client: Slack WebClient instance
        user_id: Slack user ID
        title: Success title (e.g., "Access Granted")
        message: Success details
        **kwargs: Additional fields to display (e.g., record_title="My Record")
        
    Returns:
        True if sent successfully, False otherwise
    """
    formatted_text = f"*{title}*\n\n{message}"
    
    # Add any additional fields
    if kwargs:
        formatted_text += "\n\n"
        for key, value in kwargs.items():
            field_name = key.replace('_', ' ').title()
            formatted_text += f"*{field_name}:* {value}\n"
    
    return send_dm(client, user_id, formatted_text)


def handle_invitation_sent(
    client,
    channel_id: str,
    message_ts: str,
    approver_id: str,
    requester_id: str,
    request_type: str,
    identifier: str,
    permission_value: str,
    approval_id: str
) -> None:
    """
    Handle invitation sent scenario - update approval card and notify requester.
    
    Args:
        client: Slack WebClient instance
        channel_id: Channel ID where approval card is posted
        message_ts: Message timestamp of the approval card
        approver_id: Slack user ID of the approver
        requester_id: Slack user ID of the requester
        request_type: Type of request (record/folder)
        identifier: UID of the record/folder
        permission_value: Permission level granted
        approval_id: Approval request ID
    """
    from datetime import datetime
    
    # Update approval card
    if message_ts and channel_id:
        try:
            client.chat_update(
                channel=channel_id,
                ts=message_ts,
                text=f"Invitation sent by <@{approver_id}>",
                blocks=[
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": "Share Invitation Sent",
                            "emoji": True
                        }
                    },
                    {"type": "divider"},
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": f"*Requester:* <@{requester_id}>\n"
                                    f"*{request_type.capitalize()}:* `{identifier}`\n"
                                    f"*Permission:* {permission_value}\n\n"
                                    f"Share invitation has been sent to the user's email.\n"
                                    f"They must accept the invitation and create a Keeper account to access this {request_type}."
                        }
                    },
                    {"type": "divider"},
                    {
                        "type": "context",
                        "elements": [{
                            "type": "mrkdwn",
                            "text": f"Approved by <@{approver_id}> • {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
                        }]
                    }
                ]
            )
        except Exception as e:
            logger.error(f"Failed to update approval card for invitation: {e}")
    
    # Notify requester
    try:
        client.chat_postMessage(
            channel=requester_id,
            text=f"*Share Invitation Sent*\n\n"
                 f"Your request for *{request_type}* `{identifier}` has been approved!\n\n"
                 f"However, you don't have a Keeper account yet. A share invitation has been sent to your email.\n\n"
                 f"*Next Steps:*\n"
                 f"1. Check your email for the Keeper invitation\n"
                 f"2. Accept the invitation and create a Keeper account\n"
                 f"3. The {request_type} will be automatically shared with you\n\n"
                 f"_Approved by <@{approver_id}>_"
        )
    except Exception as e:
        logger.warning(f"Could not send invitation DM to requester: {e}")

    logger.info(
        f"Pending [approval_id={approval_id}]: Invitation sent for "
        f"{request_type} (UID: {identifier}) to requester {requester_id}, "
        f"approver {approver_id}; waiting for Keeper invitation acceptance"
    )

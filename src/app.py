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
Main Keeper Slack App orchestrator.
"""

import json
from typing import Optional
from slack_bolt import App
from slack_bolt.adapter.socket_mode import SocketModeHandler

from .config import Config
from .keeper_client import KeeperClient
from .logger import logger
from .commands import (
    handle_request_record,
    handle_request_folder,
    handle_one_time_share,
    handle_create_secret
)
from .handlers import (
    handle_approve_action,
    handle_deny_action,
    handle_search_records,
    handle_search_folders,
    handle_search_modal_submit,
    handle_refine_search_action,
    handle_resync_vault_action,
    handle_approve_pedm_request,
    handle_deny_pedm_request,
)
from .handlers.device_approvals import (
    handle_approve_device,
    handle_deny_device,
)
from .handlers.pam_workflow_approvals import (
    handle_approve_pam_workflow,
    handle_deny_pam_workflow,
    handle_pam_workflow_deny_submit,
    pam_workflow_deny_ack_view,
)
from .app_home import AppHomeHandler


def _log_multichannel_summary(config) -> None:
    """
    Emit a one-shot startup summary of multi-channel approver + scope state.

    Purely diagnostic: reads the already-loaded config and prints a compact
    picture of what will happen at request time. Works identically for local
    ``slack_config.yaml`` and KSM, since both populate the same
    ``multichannel_approver`` block during load.
    """
    default_channel = config.slack.approvals_channel_id
    mc_raw = config.get('multichannel_approver', {}) or {}
    enabled = bool(mc_raw.get('enabled', False))

    # Config source (best-effort). KSM overrides file when both are present.
    source_file = getattr(config, 'source_file', None)
    ksm_loaded = getattr(config, 'ksm_loaded', False)
    if ksm_loaded and source_file:
        source = f"KSM (over file: {source_file})"
    elif ksm_loaded:
        source = "KSM"
    elif source_file:
        source = source_file
    else:
        source = "defaults / env"
    logger.info(f"Config source: {source}")

    if not enabled:
        logger.info(
            f"Multi-channel approver: disabled -> all requests route to "
            f"default channel {default_channel}"
        )
        return

    teams = [t for t in (mc_raw.get('teams', []) or []) if isinstance(t, dict)]
    total = len(teams)
    scoped_teams = sum(
        1 for t in teams
        if (t.get('allowed_folder_uids') or [])
        or (t.get('allowed_record_uids') or [])
    )

    if scoped_teams == 0:
        logger.info(
            f"Multi-channel approver: enabled, {total} team(s) mapped, "
            f"scoping OFF (no UIDs configured -> routing-only mode)"
        )
    else:
        logger.info(
            f"Multi-channel approver: enabled, {total} team(s) mapped, "
            f"scoping ON ({scoped_teams} team(s) with UIDs)"
        )

    for team in teams:
        name = str(team.get('name', '')).strip() or "<unnamed>"
        channel_id = str(team.get('channel_id', '')).strip() or "<no channel>"
        folder_uids = team.get('allowed_folder_uids') or []
        record_uids = team.get('allowed_record_uids') or []
        if folder_uids or record_uids:
            logger.info(
                f"  - {name} -> {channel_id} "
                f"(folders={len(folder_uids)}, records={len(record_uids)})"
            )
        else:
            logger.info(f"  - {name} -> {channel_id} (no UIDs -> routing-only)")

    logger.info(f"Default approval channel (fallback): {default_channel}")


class KeeperSlackApp:
    """
    Keeper Commander Slack Application.
    """
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize Keeper Slack App.
        """
        logger.info("Initializing Keeper Commander Slack App...")
        
        # Load configuration
        self.config = Config(config_path)
        logger.ok("Configuration loaded")
        
        # Initialize Keeper API client
        self.keeper_client = KeeperClient(self.config.keeper)
        logger.ok(f"Keeper client initialized: {self.config.keeper.service_url}")
        
        # Initialize Slack Bolt app
        self.slack_app = App(
            token=self.config.slack.bot_token,
            signing_secret=self.config.slack.signing_secret
        )
        logger.ok("Slack app initialized")
        
        # Register all handlers
        self._register_commands()
        self._register_interactions()
        logger.ok("All handlers registered")
        
        # Initialize Socket Mode handler
        self.socket_handler = SocketModeHandler(
            app=self.slack_app,
            app_token=self.config.slack.app_token
        )
        logger.ok("Socket Mode handler ready")
        logger.info(f"Approval channel: {self.config.slack.approvals_channel_id}")
        _log_multichannel_summary(self.config)
        
        # Initialize PEDM poller (uses config for interval and enabled flag)
        from .background import PEDMPoller
        self.pedm_poller = PEDMPoller(
            slack_client=self.slack_app.client,
            keeper_client=self.keeper_client,
            config=self.config,
            interval=self.config.pedm.polling_interval_in_sec
        )
        pedm_status = "enabled" if self.config.pedm.enabled else "disabled"
        logger.ok(f"PEDM poller initialized ({pedm_status}, interval: {self.config.pedm.polling_interval_in_sec}s)")
        
        # Initialize Cloud SSO Device Approval poller
        from .background.device_poller import DeviceApprovalPoller
        self.device_poller = DeviceApprovalPoller(
            slack_client=self.slack_app.client,
            keeper_client=self.keeper_client,
            config=self.config,
            interval=self.config.device_approval.polling_interval_in_sec
        )
        device_status = "enabled" if self.config.device_approval.enabled else "disabled"
        logger.ok(f"Cloud SSO Device Approval poller initialized ({device_status}, interval: {self.config.device_approval.polling_interval_in_sec}s)")

        # Initialize KeeperPAM Workflow approval poller
        from .background.pam_workflow_poller import PAMWorkflowPoller
        workflow_cfg = self.config.workflow_approval
        self.pam_workflow_poller = PAMWorkflowPoller(
            slack_client=self.slack_app.client,
            keeper_client=self.keeper_client,
            config=self.config,
            interval=workflow_cfg.polling_interval_in_sec
        )
        workflow_status = "enabled" if workflow_cfg.enabled else "disabled"
        logger.ok(f"PAM Workflow approval poller initialized ({workflow_status}, interval: {workflow_cfg.polling_interval_in_sec}s)")

        # Initialize App Home handler
        self.app_home_handler = AppHomeHandler(self.config, self.keeper_client)
        self._register_app_home_events()
        logger.ok("App Home handler initialized")
    
    def _register_commands(self):
        """Register all slash command handlers."""
        
        @self.slack_app.command("/keeper-request-record")
        def cmd_request_record(ack, body, client, respond):
            ack()
            handle_request_record(body, client, respond, self.config, self.keeper_client)
        
        @self.slack_app.command("/keeper-request-folder")
        def cmd_request_folder(ack, body, client, respond):
            ack()
            handle_request_folder(body, client, respond, self.config, self.keeper_client)
        
        @self.slack_app.command("/keeper-one-time-share")
        def cmd_one_time_share(ack, body, client, respond):
            ack()
            handle_one_time_share(body, client, respond, self.config, self.keeper_client)

        @self.slack_app.command("/keeper-create-secret")
        def cmd_create_secret(ack, body, client, respond):
            ack()
            handle_create_secret(body, client, respond, self.config, self.keeper_client)

    
    def _register_interactions(self):
        """Register all interaction handlers."""
        
        # Approval buttons
        @self.slack_app.action("approve_request")
        def action_approve(ack, body, client):
            ack()
            handle_approve_action(body, client, self.config, self.keeper_client)
        
        @self.slack_app.action("deny_request")
        def action_deny(ack, body, client):
            ack()
            handle_deny_action(body, client, self.config, self.keeper_client)
        
        # PEDM approval buttons
        @self.slack_app.action("approve_pedm_request")
        def action_approve_pedm(ack, body, client):
            ack()
            handle_approve_pedm_request(body, client, self.config, self.keeper_client)
        
        @self.slack_app.action("deny_pedm_request")
        def action_deny_pedm(ack, body, client):
            ack()
            handle_deny_pedm_request(body, client, self.config, self.keeper_client)
        
        # Device approval buttons
        @self.slack_app.action("approve_device")
        def action_approve_device(ack, body, client):
            ack()
            handle_approve_device(body, client, self.config, self.keeper_client)
        
        @self.slack_app.action("deny_device")
        def action_deny_device(ack, body, client):
            ack()
            handle_deny_device(body, client, self.config, self.keeper_client)

        # PAM Workflow approval buttons (approver DMs)
        @self.slack_app.action("approve_pam_workflow")
        def action_approve_pam_workflow(ack, body, client):
            ack()
            handle_approve_pam_workflow(body, client, self.config, self.keeper_client)

        @self.slack_app.action("deny_pam_workflow")
        def action_deny_pam_workflow(ack, body, client):
            ack()
            handle_deny_pam_workflow(body, client, self.config, self.keeper_client)

        # "Open in Keeper Vault" link button (multi-approval requests): Slack
        # opens the URL itself; the click still has to be acknowledged.
        @self.slack_app.action("open_pam_workflow_vault")
        def action_open_pam_workflow_vault(ack):
            ack()

        # Search buttons
        @self.slack_app.action("search_records")
        def action_search_records(ack, body, client):
            ack()
            handle_search_records(body, client, self.config, self.keeper_client)
        
        @self.slack_app.action("search_folders")
        def action_search_folders(ack, body, client):
            ack()
            handle_search_folders(body, client, self.config, self.keeper_client)
        
        @self.slack_app.action("search_one_time_shares")
        def action_search_one_time_shares(ack, body, client):
            ack()
            handle_search_records(body, client, self.config, self.keeper_client)

        @self.slack_app.action("item_selection")
        def action_item_selection(ack, body, client):
            """Refresh search modal on radio selection (for PAM rotate checkbox)."""
            ack()
            from .handlers.modals import handle_item_selection_action
            handle_item_selection_action(body, client, self.config, self.keeper_client)
        
        # Dropdown selectors on approval cards
        @self.slack_app.action("select_duration")
        def action_select_duration(ack):
            """Acknowledge duration dropdown selection."""
            ack()

        
        @self.slack_app.action("select_permission")
        def action_select_permission(ack, body, client):
            """Handle permission dropdown selection - dynamically show/hide duration."""
            ack()
            
            try:
                import json
                
                # Get selected permission
                selected_permission = body["actions"][0]["selected_option"]["value"]
                
                # Determine if duration should be shown.
                PERMANENT_ONLY = [
                    "can_share", "edit_and_share", "change_owner",
                    "manage_users", "manage_all",
                    "owner",
                ]
                show_duration = selected_permission not in PERMANENT_ONLY
                
                # Check if this is a modal or a message
                if "view" in body:
                    # MODAL: Rebuild search modal
                    from .views import build_search_modal
                    
                    view = body["view"]
                    metadata = json.loads(view["private_metadata"])
                    
                    updated_modal = build_search_modal(
                        query=metadata.get("query", ""),
                        search_type=metadata.get("search_type", "record"),
                        results=metadata.get("cached_results", []),
                        approval_data=metadata,
                        loading=False,
                        show_duration=show_duration
                    )
                    
                    client.views_update(view_id=view["id"], view=updated_modal)
                    logger.info(f"Updated modal: show_duration={show_duration} for permission={selected_permission}")
                    
                elif "message" in body:
                    # MESSAGE: Update approval card (UID-based requests)
                    from .views import build_permission_selector_block
                    from .utils import get_duration_options
                    from .models import RequestType
                    
                    message = body["message"]
                    channel = body["channel"]["id"]
                    message_ts = message["ts"]
                    blocks = message.get("blocks", [])
                    
                    # Determine request type from header
                    request_type = RequestType.RECORD
                    for block in blocks:
                        if block.get("type") == "header":
                            header_text = block.get("text", {}).get("text", "")
                            if "Folder" in header_text:
                                request_type = RequestType.FOLDER
                            break
                    is_pam_target = any(
                        b.get("block_id") == "pam_rotate_actions" for b in blocks
                    )

                    previous_duration_value = "5m"
                    raw_state = body.get("state")
                    state_values = (
                        raw_state.get("values", {})
                        if isinstance(raw_state, dict)
                        else {}
                    )
                    state_candidate = None
                    for _bid, block_values in state_values.items():
                        if not isinstance(block_values, dict):
                            continue
                        select_action = block_values.get("select_duration")
                        if not select_action:
                            continue
                        selected = select_action.get("selected_option") or {}
                        candidate = selected.get("value")
                        if candidate:
                            state_candidate = candidate
                            break
                    if state_candidate:
                        previous_duration_value = state_candidate
                    else:
                        for b in blocks:
                            if b.get("block_id") != "duration_selector":
                                continue
                            existing_initial = (
                                b.get("accessory", {}).get("initial_option") or {}
                            )
                            candidate = existing_initial.get("value")
                            if candidate:
                                previous_duration_value = candidate
                            break
                    
                    # Rebuild blocks with updated duration visibility
                    new_blocks = []
                    for block in blocks:
                        block_id = block.get("block_id", "")
                        accessory = block.get("accessory", {})
                        action_id = accessory.get("action_id", "")
                        
                        # Skip old duration selector block
                        if block_id == "duration_selector" or action_id == "select_duration":
                            continue
                        
                        # Skip old permanent notice context block
                        if block.get("type") == "context":
                            elements = block.get("elements", [])
                            if elements and "Permanent Access" in elements[0].get("text", ""):
                                continue
                        
                        # After permission selector, add duration or permanent notice
                        if action_id == "select_permission":
                            new_blocks.append(block)  # Keep permission selector
                            
                            if show_duration:
                                duration_options = get_duration_options(
                                    exclude_permanent=is_pam_target
                                )
                                # If "No Expiration" is filtered out but the
                                # previous selection was permanent, fall back
                                # to 5m so initial_option always resolves.
                                effective_duration_value = previous_duration_value
                                if (
                                    is_pam_target
                                    and effective_duration_value == "permanent"
                                ):
                                    effective_duration_value = "5m"
                                duration_initial = next(
                                    (
                                        opt for opt in duration_options
                                        if opt.get("value") == effective_duration_value
                                    ),
                                    {
                                        "text": {"type": "plain_text", "text": "5 minutes"},
                                        "value": "5m",
                                    },
                                )
                                new_blocks.append({
                                    "type": "section",
                                    "block_id": "duration_selector",
                                    "text": {"type": "mrkdwn", "text": "*Grant Access For:*"},
                                    "accessory": {
                                        "type": "static_select",
                                        "action_id": "select_duration",
                                        "options": duration_options,
                                        "initial_option": duration_initial,
                                    }
                                })
                            else:
                                new_blocks.append({
                                    "type": "context",
                                    "elements": [{"type": "mrkdwn", "text": "ℹ️ *Permanent Access:* This permission does not support time limits."}]
                                })
                        else:
                            new_blocks.append(block)
                    
                    # Update the message
                    client.chat_update(
                        channel=channel,
                        ts=message_ts,
                        blocks=new_blocks,
                        text="Access Request"
                    )
                    logger.info(
                        f"Updated message: show_duration={show_duration} for "
                        f"permission={selected_permission} "
                        f"(is_pam_target={is_pam_target}, "
                        f"preserved_duration={previous_duration_value})"
                    )
                    
            except Exception as e:
                logger.error(f"Failed to update on permission change: {e}")
                import traceback
                traceback.print_exc()

        
        # Search modal action buttons
        @self.slack_app.action("refine_search_action")
        def action_refine_search(ack, body, client):
            ack()
            handle_refine_search_action(body, client, self.config, self.keeper_client)

        @self.slack_app.action("resync_vault_action")
        def action_resync_vault(ack, body, client):
            """
            Handle the Re-sync Vault button (accessory on the results line).
            Ack immediately within Slack's 3s window; the handler runs
            Commander ``sync-down`` + re-runs the current search and updates
            the modal in place via ``views_update``.
            """
            ack()
            try:
                handle_resync_vault_action(body, client, self.config, self.keeper_client)
            except Exception as e:
                logger.error(f"Failed to handle Re-sync Vault action: {e}")
                import traceback
                traceback.print_exc()

        @self.slack_app.action("create_new_record_action")
        def action_create_new_record(ack, body, client):
            ack()
            from .handlers.modals import handle_create_new_record_action
            handle_create_new_record_action(body, client, self.config, self.keeper_client)
        
        @self.slack_app.action("self_destructive_checkbox")
        def action_self_destruct_checkbox(ack, body, client):
            """Handle self-destruct checkbox toggle to show/hide expiration field."""
            ack()
            
            try:
                # Get current checkbox state
                selected_options = body["actions"][0].get("selected_options", [])
                is_checked = len(selected_options) > 0

                # Get modal data
                view = body["view"]
                view_id = view["id"]
                metadata = json.loads(view["private_metadata"])

                # Preserve the current vault-type toggle when rerendering
                # (the self-destruct path is only meaningful in Classic mode,
                # but the user can toggle either way).
                use_classic = bool(metadata.get("use_classic", False))

                # Rebuild modal with expiration field shown/hidden
                from .views import build_create_record_modal
                updated_modal = build_create_record_modal(
                    approval_data=metadata,
                    original_query="",
                    show_expiration=is_checked,  # Show dropdown only if checked
                    use_classic=use_classic,
                )
                
                # Update the modal
                client.views_update(
                    view_id=view_id,
                    view=updated_modal
                )

            except Exception as e:
                logger.error(f"Error handling self-destruct checkbox: {e}")
                import traceback
                traceback.print_exc()

        @self.slack_app.action("classic_vault_checkbox")
        def action_classic_vault_checkbox(ack, body, client):
            """
            Re-render the create-record modal when the operator toggles the
            "Use Classic permission model" checkbox so the form can show or
            hide the self-destruct controls (Classic-only) and the inline
            Nested Share Folder hint.
            """
            ack()
            try:
                from .handlers.modals import handle_create_record_classic_vault_action
                handle_create_record_classic_vault_action(
                    body, client, self.config, self.keeper_client
                )
            except Exception as e:
                logger.error(f"Error handling classic-vault checkbox: {e}")
                import traceback
                traceback.print_exc()
        
        # Modal submissions
        @self.slack_app.view("search_modal_submit")
        def view_search_submit(ack, body, client):
            # Pass ack to handler so it can show errors in modal
            try:
                handle_search_modal_submit(ack, body, client, self.config, self.keeper_client)
            except Exception as e:
                logger.error(f"Error processing search modal submission: {e}")
                import traceback
                traceback.print_exc()
                # Acknowledge with error if handler failed
                try:
                    ack()
                except:
                    pass
        
        @self.slack_app.view("create_record_modal_submit")
        def view_create_record_submit(ack, body, client):
            ack()
            try:
                from .handlers.modals import handle_create_record_submit
                handle_create_record_submit(body, client, self.config, self.keeper_client)
            except Exception as e:
                logger.error(f"Error creating record: {e}")
                import traceback
                traceback.print_exc()
        
        # PAM Workflow deny-reason modal: ack at once with a loader
        @self.slack_app.view("pam_workflow_deny_modal_submit")
        def view_pam_workflow_deny_submit(ack, body, client):
            try:
                ack_view, proceed = pam_workflow_deny_ack_view(body)
            except Exception as e:
                logger.error(f"Error checking PAM workflow request state: {e}", exc_info=True)
                ack_view, proceed = None, True
            if ack_view:
                ack(response_action="update", view=ack_view)
            else:
                ack()
            if not proceed:
                return
            try:
                handle_pam_workflow_deny_submit(body, client, self.config, self.keeper_client)
            except Exception as e:
                logger.error(f"Error processing PAM workflow deny: {e}", exc_info=True)

        # Command input modals (when user runs command without arguments)
        @self.slack_app.view("request_record_modal_submit")
        def view_request_record_submit(ack, body, client):
            from .handlers.modals import handle_request_record_modal_submit
            result = handle_request_record_modal_submit(body, client, self.config, self.keeper_client)
            ack(result) if result else ack()
        
        @self.slack_app.view("request_folder_modal_submit")
        def view_request_folder_submit(ack, body, client):
            from .handlers.modals import handle_request_folder_modal_submit
            result = handle_request_folder_modal_submit(body, client, self.config, self.keeper_client)
            ack(result) if result else ack()
        
        @self.slack_app.view("one_time_share_modal_submit")
        def view_one_time_share_submit(ack, body, client):
            from .handlers.modals import handle_one_time_share_modal_submit
            result = handle_one_time_share_modal_submit(body, client, self.config, self.keeper_client)
            ack(result) if result else ack()
        
        # Create secret modal submissions(For Requesting/End-users Users)
        @self.slack_app.view("create_secret_folder_select")
        def view_create_secret_folder(ack, body, client):
            from .handlers.create_secret import handle_create_secret_folder_select
            handle_create_secret_folder_select(ack, body, client, self.config, self.keeper_client)
        
        @self.slack_app.view("create_secret_submit")
        def view_create_secret_submit(ack, body, client):
            from .handlers.create_secret import handle_create_secret_submit
            handle_create_secret_submit(ack, body, client, self.config, self.keeper_client)
    
    def _register_app_home_events(self):
        """Register App Home tab event handlers."""
        
        @self.slack_app.event("app_home_opened")
        def handle_app_home_opened(client, event):
            """Handle when user opens the App Home tab."""
            self.app_home_handler.handle_app_home_opened(client, event)
        
        @self.slack_app.action("test_keeper_connection")
        def action_test_connection(ack, body, client):
            """Handle Test Connection button click."""
            self.app_home_handler.handle_test_connection(ack, body, client)
        
        @self.slack_app.action("save_keeper_settings")
        def action_save_settings(ack, body, client):
            """Handle Save Settings button click."""
            self.app_home_handler.handle_save_settings(ack, body, client)

    
    def start(self):
        """
        Start the Slack app in Socket Mode.
        """
        print("\n" + "="*60)
        print("Starting Keeper Commander Slack App")
        print("="*60)
        logger.ok("Socket Mode enabled")
        logger.info("Listening for Slack commands and interactions...")
        print("="*60 + "\n")
        
        # Check Keeper connectivity
        if self.keeper_client.health_check():
            logger.ok("Keeper Service Mode is accessible\n")
        else:
            logger.warning("Cannot reach Keeper Service Mode")
            print(f"   URL: {self.config.keeper.service_url}")
            print("   The app will start but commands may fail.\n")
        
        # Start PEDM poller in background (if enabled in config)
        if self.config.pedm.enabled:
            try:
                self.pedm_poller.start()
            except Exception as e:
                logger.warning(f"Could not start PEDM poller: {e}")
        else:
            logger.info("PEDM polling is disabled (set pedm.enabled=true in config to enable)")
        
        # Start Cloud SSO Device Approval poller in background (if enabled in config)
        if self.config.device_approval.enabled:
            try:
                self.device_poller.start()
            except Exception as e:
                logger.warning(f"Could not start Cloud SSO Device Approval poller: {e}")
        else:
            logger.info("Cloud SSO Device Approval polling is disabled (set device_approval.enabled=true in config to enable)")

        # Start PAM Workflow approval poller in background (if enabled in config)
        if self.config.workflow_approval.enabled:
            try:
                self.pam_workflow_poller.start()
            except Exception as e:
                logger.warning(f"Could not start PAM Workflow approval poller: {e}")
        else:
            logger.info("PAM Workflow approval polling is disabled (set workflow_approval.enabled=true in config to enable)")

        try:
            self.socket_handler.start()
        except KeyboardInterrupt:
            logger.info("Shutting down Keeper Slack App...")
            print("Goodbye!\n")


# Entry point for running directly
if __name__ == "__main__":
    app = KeeperSlackApp()
    app.start()

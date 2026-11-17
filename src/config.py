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

"""Configuration management for Keeper Slack Integration."""

import os
import yaml
from typing import Dict, Any, Optional
from dataclasses import dataclass, field

from .logger import logger
from .utils import fix_service_url_for_docker

WORKFLOW_MIN_POLLING_INTERVAL = 10
"""Lowest allowed PAM workflow polling interval (seconds), to protect Commander."""


@dataclass
class SlackConfig:
    """Slack application configuration."""
    
    app_token: str
    """App-level token for Socket Mode (xapp-1-...)"""
    
    bot_token: str
    """Bot user OAuth token (xoxb-...)"""
    
    signing_secret: str
    """Signing secret for verifying requests from Slack"""
    
    approvals_channel_id: str
    """Channel ID where approval requests are posted"""


@dataclass
class KeeperConfig:
    """Keeper Service Mode configuration."""
    
    service_url: str
    """URL of Keeper Commander Service Mode server"""
    
    api_key: Optional[str] = None
    """API key for authenticating with Service Mode (if required)"""


@dataclass
class PEDMConfig:
    """PEDM (Privileged Elevation & Delegation Management) polling configuration."""
    
    enabled: bool = False
    """Whether PEDM polling is enabled"""
    
    polling_interval_in_sec: int = 120
    """Polling interval in seconds (default: 120 = 2 minutes)"""


@dataclass
class DeviceApprovalConfig:
    """Cloud SSO Device Approval polling configuration."""
    
    enabled: bool = False
    """Whether Cloud SSO Device Approval polling is enabled"""
    
    polling_interval_in_sec: int = 120
    """Polling interval in seconds (default: 120 = 2 minutes)"""


@dataclass
class WorkflowApprovalConfig:
    """KeeperPAM Workflow approval polling configuration."""

    enabled: bool = False
    """Whether PAM workflow approval polling is enabled"""

    polling_interval_in_sec: int = 120
    """Polling interval in seconds (default: 120 = 2 minutes, minimum: 10)"""

    service_account_email: Optional[str] = None
    """Commander service account email, excluded from approver DMs. When not
    set, it is resolved from Commander (``whoami``) at startup."""


@dataclass
class MultiChannelApproverConfig:
    """Team-based multi-channel approver routing configuration."""

    enabled: bool = False
    """Whether team-based approval routing is enabled. When False, all
    approval requests go to the single global approvals channel (current
    behavior)."""

    teams: Dict[str, str] = field(default_factory=dict)
    """Mapping of Keeper team name -> Slack approval channel ID. Sourced from
    slack_config.yaml for local dev today; later from KSM."""


class Config:
    """
    Application configuration manager.
    
    Loads configuration from YAML file (for local development) and KSM records (for Docker/production).
    """
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize configuration.
        """
        self._data = {}
        # Source tracking (used only for startup diagnostics; does not affect
        # runtime behavior). Both may be true when KSM overrides a local file.
        self.source_file: Optional[str] = None
        self.ksm_loaded: bool = False
        
        # Try to load from file (for local development)
        if config_path and os.path.exists(config_path):
            self._load_from_file(config_path)
        else:
            # Try default locations
            self._try_default_locations()
        
        # Try to load from KSM (for Docker/production)
        self._load_from_ksm()
        
        # Validate required fields
        self._validate()
    
    def _load_from_file(self, config_path: str):
        """Load configuration from YAML file."""
        try:
            with open(config_path, 'r') as f:
                file_config = yaml.safe_load(f)
                if file_config:
                    self._data.update(file_config)
                    self.source_file = config_path
        except Exception as e:
            logger.warning(f"Could not load config file {config_path}: {e}")
    
    def _try_default_locations(self):
        """Try to load configuration from default locations."""
        default_paths = [
            os.path.expanduser("~/.keeper/slack_config.yaml"),
            "./slack_config.yaml",
            "./config/slack_config.yaml"
        ]
        
        for path in default_paths:
            if os.path.exists(path):
                self._load_from_file(path)
                break
    
    def _load_from_ksm(self):
        """Load configuration from KSM records."""

        ksm_config = None
        commander_record = None
        slack_record = None
        
        # Check for Docker configs (mounted files)
        docker_config_path = '/run/secrets/ksm-config'
        docker_commander_path = '/run/secrets/commander-record'
        docker_slack_path = '/run/secrets/slack-record'
        
        if os.path.exists(docker_config_path):
            try:
                with open(docker_config_path, 'r') as f:
                    ksm_config = f.read().strip()
                logger.debug("Read KSM config from Docker config file")
            except Exception as e:
                logger.warning(f"Failed to read KSM config from Docker config: {e}")
        
        if os.path.exists(docker_commander_path):
            try:
                with open(docker_commander_path, 'r') as f:
                    commander_record = f.read().strip()
                logger.debug("Read commander record from Docker config file")
            except Exception as e:
                logger.warning(f"Failed to read commander record from Docker config: {e}")
        
        if os.path.exists(docker_slack_path):
            try:
                with open(docker_slack_path, 'r') as f:
                    slack_record = f.read().strip()
                logger.debug("Read slack record from Docker config file")
            except Exception as e:
                logger.warning(f"Failed to read slack record from Docker config: {e}")
        
        # Fallback to environment variables if Docker configs not found
        if not ksm_config:
            ksm_config = os.environ.get('KSM_CONFIG')
        if not commander_record:
            commander_record = os.environ.get('COMMANDER_RECORD', 'CSMD config')  # Default title
        if not slack_record:
            slack_record = os.environ.get('SLACK_RECORD', 'CSMD slack config')  # Default title
        
        # If KSM config is not provided, skip KSM loading (local development mode)
        if not ksm_config:
            logger.debug("KSM config not found, skipping KSM credential fetch (local development mode)")
            return
        
        if not commander_record and not slack_record:
            logger.debug("No KSM record titles provided, skipping KSM credential fetch")
            return
        
        try:
            from .ksm_utils import fetch_credentials_from_ksm
            ksm_data = fetch_credentials_from_ksm(
                ksm_config=ksm_config,
                commander_record_title=commander_record,
                slack_record_title=slack_record
            )
            
            # Merge KSM data into config (KSM takes precedence over file)
            for section, values in ksm_data.items():
                if section not in self._data:
                    self._data[section] = {}
                self._data[section].update(values)

            self.ksm_loaded = True
            logger.info("Loaded configuration from KSM records")
        except Exception as e:
            logger.warning(f"Failed to load from KSM: {e}")

    
    def _validate(self):
        """Validate required configuration fields."""
        # Note: keeper.service_url is optional here - can be configured via App Home
        # and loaded from ~/.keeper/slack_dynamic_settings.yaml
        required_fields = [
            ('slack', 'app_token', 'SLACK_APP_TOKEN'),
            ('slack', 'bot_token', 'SLACK_BOT_TOKEN'),
            ('slack', 'signing_secret', 'SLACK_SIGNING_SECRET'),
            ('slack', 'approvals_channel_id', 'APPROVALS_CHANNEL_ID'),
        ]
        
        missing = []
        for section, key, env_var in required_fields:
            if section not in self._data or key not in self._data[section]:
                missing.append(env_var)
        
        if missing:
            raise ValueError(
                f"Missing required configuration: {', '.join(missing)}\n\n"
                f"For local development: Set these in slack_config.yaml\n"
                f"For Docker/production: Set KSM_CONFIG, COMMANDER_RECORD, and SLACK_RECORD environment variables\n"
                f"See slack Gitbook for detailed instructions."
            )
    
    @property
    def slack(self) -> SlackConfig:
        """Get Slack configuration."""
        slack_data = self._data['slack']
        return SlackConfig(
            app_token=slack_data['app_token'],
            bot_token=slack_data['bot_token'],
            signing_secret=slack_data['signing_secret'],
            approvals_channel_id=slack_data['approvals_channel_id']
        )
    
    @property
    def keeper(self) -> KeeperConfig:
        """
        Get Keeper configuration.

        """
        # Dynamic settings via App Home UI (DISABLED)
        # Uncomment below to re-enable UI settings
        # try:
        #     from .settings_store import get_settings_store
        #     settings_store = get_settings_store()
        #     dynamic_settings = settings_store.load()
        #     
        #     if dynamic_settings and dynamic_settings.service_url:
        #         logger.info(f"Using dynamic Keeper settings: {dynamic_settings.service_url}")
        #         return KeeperConfig(
        #             service_url=dynamic_settings.service_url,
        #             api_key=dynamic_settings.api_key
        #         )
        # except Exception as e:
        #     logger.debug(f"Could not load dynamic settings: {e}")
        
        # Load config from YAML file or environment variables
        keeper_data = self._data.get('keeper', {})
        if keeper_data.get('service_url'):
            # Fix localhost -> commander for Docker
            service_url = fix_service_url_for_docker(keeper_data.get('service_url'))
            return KeeperConfig(
                service_url=service_url,
                api_key=keeper_data.get('api_key')
            )
        
        # Default fallback - configure via config file or KSM
        logger.info("No Keeper config found. Configure via  KSM records (Docker) slack_config.yaml (local) or.")
        default_url = fix_service_url_for_docker('http://localhost:8080')
        return KeeperConfig(
            service_url=default_url,
            api_key=None
        )
    
    @property
    def pedm(self) -> PEDMConfig:
        """
        Get PEDM polling configuration.
        """
        pedm_data = self._data.get('pedm', {})
        return PEDMConfig(
            enabled=pedm_data.get('enabled', False),
            polling_interval_in_sec=pedm_data.get('polling_interval_in_sec', 120)
        )
    
    @property
    def device_approval(self) -> DeviceApprovalConfig:
        """
        Get Cloud SSO Device Approval polling configuration.
        """
        device_data = self._data.get('device_approval', {})
        return DeviceApprovalConfig(
            enabled=device_data.get('enabled', False),
            polling_interval_in_sec=device_data.get('polling_interval_in_sec', 120)
        )
    
    @property
    def workflow_approval(self) -> WorkflowApprovalConfig:
        """
        Get KeeperPAM Workflow approval polling configuration.
        """
        wf_data = self._data.get('workflow_approval', {}) or {}
        enabled = wf_data.get('enabled', False)
        if isinstance(enabled, str):
            enabled = enabled.lower() in ('true', '1', 'yes')
        try:
            interval = int(wf_data.get('polling_interval_in_sec', 120))
        except (ValueError, TypeError):
            interval = 120
        if interval < WORKFLOW_MIN_POLLING_INTERVAL:
            if not getattr(self, '_warned_workflow_interval', False):
                logger.warning(
                    f"workflow_approval.polling_interval_in_sec={interval} is below "
                    f"the minimum; using {WORKFLOW_MIN_POLLING_INTERVAL}s"
                )
                self._warned_workflow_interval = True
            interval = WORKFLOW_MIN_POLLING_INTERVAL
        service_account_email = str(wf_data.get('service_account_email') or '').strip() or None
        return WorkflowApprovalConfig(
            enabled=bool(enabled),
            polling_interval_in_sec=interval,
            service_account_email=service_account_email,
        )

    @property
    def multichannel_approver(self) -> MultiChannelApproverConfig:
        """
        Get team-based multi-channel approver routing configuration.

        Expected YAML shape (optional section; absence => disabled):

            multichannel_approver:
              enabled: true
              teams:
                - name: "Developer Team"
                  channel_id: "C0A42QVAY4A"
        """
        mc_data = self._data.get('multichannel_approver', {}) or {}
        teams_map: Dict[str, str] = {}
        for entry in (mc_data.get('teams', []) or []):
            if not isinstance(entry, dict):
                continue
            name = entry.get('name')
            channel_id = entry.get('channel_id')
            if name and channel_id:
                teams_map[str(name).strip()] = str(channel_id).strip()
        return MultiChannelApproverConfig(
            enabled=bool(mc_data.get('enabled', False)),
            teams=teams_map,
        )

    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by key."""
        return self._data.get(key, default)
    
    def update_keeper_config(self, service_url: str, api_key: Optional[str] = None):
        """
        Update Keeper configuration dynamically.
        This saves the settings to the dynamic settings store,
        which takes priority over static configuration.
        """
        from .settings_store import get_settings_store
        settings_store = get_settings_store()
        settings_store.save(service_url=service_url, api_key=api_key)

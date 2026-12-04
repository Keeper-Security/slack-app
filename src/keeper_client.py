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
Keeper Service Mode API client.
All backend Logic is being written in this module.
"""

import requests
import shlex
import re
from typing import List, Optional, Dict, Any, Tuple
from datetime import datetime, timedelta

from .models import (
    KeeperRecord,
    KeeperFolder,
    PermissionLevel,
    NSFPermissionRole,
)
from .config import KeeperConfig
from .logger import logger
from .utils import is_pam_record_type, format_slack_local_time, parse_duration_to_seconds
from .commander_errors import log_submit_warning, submit_error


class KeeperClient:
    """
    Interacting with Keeper Commander Service Mode API.
    """
    
    def __init__(self, config: KeeperConfig):
        """
        Initialize Keeper client.
        """
        self.base_url = config.service_url
        self.api_key = config.api_key
        
        # Create session for connection pooling
        self.session = requests.Session()
        
        if self.api_key:
            self.session.headers.update({
                'api-key': self.api_key,
                'Content-Type': 'application/json'
            })
        
        # Fetch and cache server domain
        self.server_domain = self._fetch_server_domain()

        # record_uid -> (fetched_at, parsed `pam workflow read` output)
        self._pam_workflow_config_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}

    def health_check(self) -> bool:
        """
        It Checks if Keeper Service Mode is accessible or not.
        """
        try:
            response = self.session.get(f'{self.base_url}/queue/status', timeout=5)
            return response.status_code == 200
        except Exception:
            return False
    
    def _fetch_server_domain(self) -> str:
        """
        Fetch the Keeper server domain using the 'server' command.
        """
        default_domain = "keepersecurity.com"
        
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "server"},
                timeout=10
            )
            
            if response.status_code != 202:
                logger.warning(f"Failed to fetch server domain: {response.status_code}, using default")
                return default_domain
            
            result = response.json()
            request_id = result.get('request_id')
            
            if not request_id:
                logger.warning("No request_id for server command, using default domain")
                return default_domain
            
            # Poll for result
            result_data = self._poll_for_result(request_id, max_wait=10)
            
            if not result_data:
                logger.warning("Server command timed out, using default domain")
                return default_domain
            
            if result_data.get('status') == 'success':
                return result_data.get('message', default_domain)
            else:
                logger.warning("Server command failed, using default domain")
                return default_domain
                
        except Exception as e:
            logger.warning(f"Exception fetching server domain: {e}, using default")
            return default_domain
    
    def update_credentials(self, service_url: str, api_key: Optional[str] = None):
        """
        Update the client credentials dynamically without restart the slack app server.
        """
        # Update base URL
        self.base_url = service_url
        
        # Update API key and session headers
        if api_key:
            self.api_key = api_key
            self.session.headers.update({
                'api-key': api_key,
                'Content-Type': 'application/json'
            })
        
        logger.ok(f"Keeper client credentials updated: {self.base_url}")
    
    def _sanitize_search_query(self, query: str) -> str:
        """
        Sanitize search query to prevent command injection.
        Removes dangerous shell characters.
        """
        if not query:
            return query
        
        # Characters that could be used for command injection
        dangerous_chars = [';', '|', '&', '$', '`', '(', ')', '{', '}', '[', ']', 
                          '!', '\\', '\n', '\r', '\x00', '<', '>', '"', "'"]
        
        sanitized = query
        for char in dangerous_chars:
            sanitized = sanitized.replace(char, '')
        
        return sanitized.strip()
    
    def search_records(
        self,
        query: str,
        limit: int = 20,
        for_one_time_share: bool = False,
    ) -> Tuple[List[KeeperRecord], Optional[Dict[str, Any]]]:
        """
        Search for records using Service Mode search command with category filter.
        """
        try:
            safe_query = self._sanitize_search_query(query)
            if not safe_query:
                logger.debug("Empty query after sanitization")
                return [], None

            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": f'search -c r "{safe_query}" --format=json'},
                timeout=10
            )

            if response.status_code != 202:
                log_submit_warning(response.status_code, "search -c r")
                if response.status_code in (401, 403):
                    return [], submit_error(response.status_code)
                return [], None

            request_id = response.json().get('request_id')
            if not request_id:
                logger.debug("No request_id received")
                return [], None

            result_data = self._poll_for_result(request_id, max_wait=30)
            if not result_data:
                logger.debug("Search command timed out or failed")
                return [], None

            return self._parse_search_records_results(
                result_data, limit, for_one_time_share=for_one_time_share
            ), None

        except Exception as e:
            logger.debug(f"Error searching records: {e}")
            import traceback
            traceback.print_exc()
        return [], None
    
    def search_folders(
        self, query: str, limit: int = 20
    ) -> Tuple[List[KeeperFolder], Optional[Dict[str, Any]]]:
        """
        Search for shared folders using Service Mode search command with category filter.
        """
        try:
            safe_query = self._sanitize_search_query(query)
            if not safe_query:
                logger.debug("Empty query after sanitization")
                return [], None

            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": f'search -c s,d "{safe_query}" --format=json'},
                timeout=10
            )

            if response.status_code != 202:
                log_submit_warning(response.status_code, "search -c s")
                if response.status_code in (401, 403):
                    return [], submit_error(response.status_code)
                return [], None

            request_id = response.json().get('request_id')
            if not request_id:
                logger.debug("No request_id received")
                return [], None

            result_data = self._poll_for_result(request_id, max_wait=10)
            if not result_data:
                logger.debug("Search command timed out or failed")
                return [], None

            return self._parse_search_folders_results(result_data, limit), None

        except Exception as e:
            logger.debug(f"Error searching folders: {e}")
            import traceback
            traceback.print_exc()
        return [], None

    _FOLDER_ITEM_TYPES = frozenset({
        'shared_folder', 'nested_share_folder', 'user_folder', 'folder',
    })

    @staticmethod
    def _pick_search_result_by_uid(
        data: Any, uid: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Return the search row whose ``uid`` exactly matches ``uid``.

        Commander ``search <uid>`` can return multiple rows; the first row is
        not always the requested item (e.g. a nearby record can appear first).
        """
        if not isinstance(data, list) or not uid:
            return None
        target = str(uid).strip()
        for item in data:
            if not isinstance(item, dict):
                continue
            if str(item.get('uid', '')).strip() == target:
                return item
        return None

    def _search_items_by_uid(self, uid: str) -> List[Dict[str, Any]]:
        """Run ``search <uid> --format=json`` and return the result rows."""
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": f"search {uid} --format=json"},
                timeout=10,
            )
            if response.status_code != 202:
                logger.error(
                    f"Failed to submit search command for {uid}: "
                    f"{response.status_code}"
                )
                return []

            result_id = response.json().get('request_id')
            if not result_id:
                logger.error(f"No request_id received for search {uid}")
                return []

            final_result = self._poll_for_result(result_id)
            if not final_result:
                logger.warning(f"Search timed out for UID: {uid}")
                return []

            data = final_result.get('data')
            if not isinstance(data, list):
                return []
            return [row for row in data if isinstance(row, dict)]
        except Exception as e:
            logger.error(f"Search failed for UID {uid}: {e}")
            return []

    def get_record_by_uid(self, record_uid: str) -> Optional[KeeperRecord]:
        """
        Get record details by UID using Service Mode.
        """

        try:
            data = self._search_items_by_uid(record_uid)
            if not data:
                logger.warning(f"No search results for record UID: {record_uid}")
                return None

            record_data = self._pick_search_result_by_uid(data, record_uid)
            if not record_data:
                logger.warning(
                    f"No exact record match for UID {record_uid} "
                    f"in {len(data)} search result(s)"
                )
                return None

            # Extract basic fields
            title = record_data.get('name', 'Untitled Record')
            uid = record_data.get('uid', record_uid)

            # Check the 'type' field FIRST - this tells us if it's a folder or record
            item_type = record_data.get('type', 'record')

            if item_type in self._FOLDER_ITEM_TYPES:
                logger.warning(
                    f"UID {record_uid} resolved to folder type {item_type!r}; "
                    f"expected a record"
                )
                return None
            
            # Initialize notes
            notes = ''
            details_str = record_data.get('details', '')
            record_type = 'login'  # default for records

            if details_str:
                parts = details_str.split(', ')
                for part in parts:
                    if part.startswith('Type: '):
                        record_type = part.replace('Type: ', '').strip()
                    elif part.startswith('Description: '):
                        notes = part.replace('Description: ', '').strip()

            record_is_nsf = self._record_is_nsf(details_str)
            logger.info(f"Found record: {title} (type: {record_type})")

            return KeeperRecord(
                uid=uid,
                title=title,
                record_type=record_type,
                folder_uid=None,
                notes=notes,
                is_nsf=record_is_nsf,
            )
            
        except Exception as e:
            logger.error(f"Failed to get record {record_uid}: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def get_record_owner(self, record_uid: str) -> Optional[str]:
        """
        Get the owner email of a record.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": f"get --format=json {record_uid}"},
                timeout=10
            )
            
            if response.status_code != 202:
                logger.error(f"Failed to submit get command: {response.status_code}")
                return None
            
            result_data = response.json()
            request_id = result_data.get('request_id')
            
            if not request_id:
                logger.error("No request_id in response")
                return None
            
            # Poll for results
            final_result = self._poll_for_result(request_id)
            
            if not final_result:
                logger.warning(f"No result for record UID: {record_uid}")
                return None

            data = final_result.get('data')
            
            if not data:
                logger.warning(f"No data in get result for UID: {record_uid}")
                return None

            user_permissions = data.get('user_permissions', [])
            
            for user_perm in user_permissions:
                if user_perm.get('owner', False):
                    owner_email = user_perm.get('username')
                    logger.info(f"Found record owner: {owner_email}")
                    return owner_email
            
            logger.warning(f"No owner found in user_permissions for record: {record_uid}")
            return None
            
        except Exception as e:
            logger.error(f"Failed to get record owner for {record_uid}: {e}")
            import traceback
            traceback.print_exc()
            return None
    
    def get_folder_by_uid(self, folder_uid: str) -> Optional[KeeperFolder]:
        """
        Get folder details by UID using Service Mode.
        """

        try:
            data = self._search_items_by_uid(folder_uid)
            if not data:
                logger.warning(f"No search results for folder UID: {folder_uid}")
                return None

            folder_data = self._pick_search_result_by_uid(data, folder_uid)
            if not folder_data:
                logger.warning(
                    f"No exact folder match for UID {folder_uid} "
                    f"in {len(data)} search result(s)"
                )
                return None

            folder_type = folder_data.get('type', 'folder')
            if folder_type not in self._FOLDER_ITEM_TYPES:
                logger.warning(
                    f"UID {folder_uid} resolved to non-folder type "
                    f"{folder_type!r}; expected a shared folder"
                )
                return None

            name = folder_data.get('name', 'Untitled Folder')
            uid = folder_data.get('uid', folder_uid)

            logger.info(f"Found folder: {name} (type: {folder_type})")

            return KeeperFolder(
                uid=uid,
                name=name,
                parent_uid=None,
                folder_type=folder_type,
                is_nsf=self._folder_is_nsf(folder_type),
            )
            
        except Exception as e:
            logger.error(f"Failed to get folder {folder_uid}: {e}")
            import traceback
            traceback.print_exc()
        return None

    def is_pam_user_folder(
        self, folder_uid: str
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Detect whether the folder is a rotate-on-expire eligible PAM user folder.
        """
        if not folder_uid:
            return False, None

        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": f"list-sf {folder_uid} --roe-eligible --format=json"},
                timeout=10,
            )

            if response.status_code != 202:
                log_submit_warning(response.status_code, "list-sf")
                # Only surface 401/403 (admin-fixable allowlist / auth errors)
                if response.status_code in (401, 403):
                    return False, submit_error(response.status_code)
                return False, None

            request_id = response.json().get('request_id')
            if not request_id:
                logger.warning("No request_id received for list-sf --roe-eligible")
                return False, None

            result_data = self._poll_for_result(request_id, max_wait=10)
            if not result_data:
                logger.warning(
                    f"list-sf --roe-eligible timed out for folder {folder_uid}"
                )
                return False, None

            if result_data.get('status') != 'success':
                logger.debug(
                    f"list-sf --roe-eligible non-success status for {folder_uid}: "
                    f"{result_data.get('status')}"
                )
                return False, None

            data = result_data.get('data')
            if isinstance(data, list) and len(data) > 0:
                logger.debug(
                    f"Folder {folder_uid} is rotate-on-expire eligible "
                    f"({len(data)} entry/entries returned)"
                )
                return True, None

            return False, None

        except Exception as e:
            logger.error(
                f"Exception in is_pam_user_folder for {folder_uid}: {e}",
                exc_info=True,
            )
            return False, None

    def grant_record_access(
        self,
        record_uid: str,
        user_email: str,
        permission: PermissionLevel,
        duration_seconds: Optional[int] = 86400,
        rotate_on_expire: bool = False,
    ) -> Dict[str, Any]:
        """
        Grant access to a record with time limit using share-record command.
        """
        try:
            sync_ok, sync_error = self.sync_down()
            if sync_error:
                return {
                    'success': False,
                    'error_code': sync_error.get('error_code'),
                    'error': sync_error.get(
                        'error', 'Commander rejected sync-down'
                    ),
                }
            if not sync_ok:
                logger.warning(
                    "sync-down before share-record did not complete cleanly; "
                    "continuing against the current Commander cache for %s",
                    record_uid,
                )

            #Prevent granting access to record owner
            record_owner = self.get_record_owner(record_uid)

            if record_owner and user_email.lower() == record_owner.lower():
                return {
                    'success': False,
                    'error': (
                        f"Cannot grant access to record owner ({user_email}). "
                        f"The user already owns this record and has access to it."
                    )
                }
            
            if permission == PermissionLevel.CHANGE_OWNER:
                # Change owner command
                cmd_parts = ["share-record", record_uid, "-e", user_email, "-a", "owner", "--force"]
                
                # Execute command (no expiration for ownership transfer)
                response = self.session.post(
                    f'{self.base_url}/executecommand-async',
                    json={"command": " ".join(cmd_parts)},
                    timeout=10
                )
                
                if response.status_code != 202:
                    return {'success': False, 'error': f"Failed to submit command: HTTP {response.status_code}"}
                
                result = response.json()
                request_id = result.get('request_id')
                
                if not request_id:
                    return {'success': False, 'error': "No request_id received from API"}
                
                result_data = self._poll_for_result(request_id, max_wait=10)
                
                if not result_data:
                    return {'success': False, 'error': "Command timed out or failed"}
                
                if result_data.get('status') == 'success':
                    return {
                        'success': True,
                        'expires_at': 'N/A (Ownership Transfer)',
                        'permission': permission.value,
                        'duration': 'permanent'
                    }
                else:
                    error_msg = result_data.get('message', 'Unknown error')
                    if isinstance(error_msg, list):
                        error_msg = '\n'.join(error_msg)
                    return {'success': False, 'error': f"Failed to transfer ownership: {error_msg}"}
            
            # Map permission level to share-record flags
            permission_flags = []
            if permission == PermissionLevel.VIEW_ONLY:
                pass
            elif permission == PermissionLevel.CAN_EDIT:
                permission_flags.append("-w")
            elif permission == PermissionLevel.CAN_SHARE:
                permission_flags.append("-s")
            elif permission == PermissionLevel.EDIT_AND_SHARE:
                permission_flags.append("-w")
                permission_flags.append("-s")


            # To ensure clean permission replacement (especially for downgrades like Edit&Share -> Can Edit),
            # we first revoke existing access, then grant the new permission

            
            # Step 1: Revoke existing access
            revoke_cmd = f"share-record {record_uid} -e {user_email} -a revoke --force"
            
            try:
                revoke_response = self.session.post(
                    f'{self.base_url}/executecommand-async',
                    json={"command": revoke_cmd},
                    timeout=10
                )
                
                if revoke_response.status_code == 202:
                    revoke_result = revoke_response.json()
                    revoke_request_id = revoke_result.get('request_id')
                    if revoke_request_id:
                        # Wait for revoke to complete
                        revoke_result_data = self._poll_for_result(revoke_request_id, max_wait=5)
                        logger.debug(f"Revoke result: {revoke_result_data}")
            except Exception as e:
                # If revoke fails (e.g., user has no existing access), continue to grant
                logger.debug(f"Revoke failed or skipped: {e}")
            
            # Step 2: Grant new permission with clean state
            # Build command parts for grant
            cmd_parts = ["share-record", record_uid, "-e", user_email, "-a", "grant"]
            cmd_parts.extend(permission_flags)
            
            # Handle expiry based on permission type
            # Permanent-only permissions should not have expiry
            PERMANENT_ONLY_PERMISSIONS = [
                PermissionLevel.CAN_SHARE,
                PermissionLevel.EDIT_AND_SHARE,
                PermissionLevel.CHANGE_OWNER
            ]
            
            if permission in PERMANENT_ONLY_PERMISSIONS:
                # For permanent permissions, don't add expiry
                expires_at_str = "Never (Permanent)"
            elif duration_seconds is not None:
                # Add time-limited access for time-limited permissions
                expire_in = self._format_duration(duration_seconds)
                cmd_parts.extend(["--expire-in", expire_in])
                expires_at = datetime.now() + timedelta(seconds=duration_seconds)
                # Render in each Slack viewer's local timezone instead of server time.
                expires_at_str = format_slack_local_time(expires_at)
                if rotate_on_expire:
                    cmd_parts.append("--rotate-on-expiration")
            else:
                expires_at_str = "Never (Permanent)"
            
            # added --force to skip confirmation prompts
            cmd_parts.append("--force")
            command = " ".join(cmd_parts)

            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {
                    'success': False,
                    'error': f"Failed to submit command: HTTP {response.status_code}"
                }
            
            result = response.json()
            request_id = result.get('request_id')
            
            if not request_id:
                return {
                    'success': False,
                    'error': "No request_id received from API"
                }
            
            # Poll for result
            result_data = self._poll_for_result(request_id, max_wait=10)
            logger.debug(f"Result data: {result_data}")
            
            if not result_data:
                return {
                    'success': False,
                    'error': "Command timed out or failed"
                }
            
            if result_data.get('status') == 'success':
                # Check if this was an invitation (user not in vault yet)
                message = result_data.get('message', [])
                if isinstance(message, list):
                    message_text = ' '.join(message).lower()
                else:
                    message_text = str(message).lower()
                
                if 'invitation has been sent' in message_text or 'repeat this command when invitation is accepted' in message_text:
                    # Invitation sent - user doesn't exist in vault yet
                    logger.info(f"Share invitation sent to user (not in vault yet)")
                    return {
                        'success': True,
                        'invitation_sent': True,
                        'expires_at': 'Pending Invitation',
                        'permission': permission.value,
                        'duration': 'permanent',
                        'message': 'Share invitation sent. User must accept the invitation and create a Keeper account before they can access this record.'
                    }
                
                pam_rotate_scheduled = bool(
                    rotate_on_expire
                    and duration_seconds is not None
                    and permission not in PERMANENT_ONLY_PERMISSIONS
                )
                return {
                    'success': True,
                    'expires_at': expires_at_str,
                    'permission': permission.value,
                    'duration': 'temporary' if duration_seconds else 'permanent',
                    'rotate_on_expire': pam_rotate_scheduled,
                }
            else:
                error_msg = result_data.get('message', result_data.get('error', 'Unknown error'))
                if isinstance(error_msg, list):
                    error_msg = '\n'.join(error_msg)
                

                error_lower = error_msg.lower()

                is_rotation_not_configured = (
                    "rotation must be already set" in error_lower
                    or (
                        "rotate" in error_lower
                        and "expiration" in error_lower
                        and "set on the record" in error_lower
                    )
                    or (
                        "--rotate-on-expiration" in error_lower
                        and (
                            "requires" in error_lower
                            or "ineligible" in error_lower
                        )
                    )
                )
                if is_rotation_not_configured:
                    return {
                        'success': False,
                        'error_code': 'pam_rotation_not_configured',
                        'error': (
                            "Rotation is not configured on this PAM User record.\n\n"
                            "Set up rotation (Gateway + rotation settings) on the record in the "
                            "Keeper Vault first, or uncheck *Rotate credentials when access expires* "
                            "and approve again."
                        ),
                    }
                
                # Check for time-limited access conflict with share permissions
                if "time-limited access" in error_lower and "re-share" in error_lower:
                    return {
                        'success': False,
                        'error': "Unable to grant record access. This user already has temporary access to this record "
                                 "which conflicts with the selected permission level.\n\n"
                                 "First remove the user's existing access, then grant the new permission."
                    }
                
                # Check for existing share conflicts (e.g., Can Edit -> Can Share)
                if "already" in error_lower and ("shared" in error_lower or "access" in error_lower):
                    return {
                        'success': False,
                        'error': "Unable to update record access. This user already has existing permissions "
                                 "that conflict with the requested permission level.\n\n"
                                 "First revoke the user's existing access, then grant the new permission."
                    }
                
                # Check for permission type conflicts
                if "cannot" in error_lower and "permission" in error_lower:
                    return {
                        'success': False,
                        'error': "Unable to grant record access. The existing permission conflicts with the new permission.\n\n"
                                 "First revoke the user's existing access, then grant the new permission."
                    }
                
                return {
                    'success': False,
                    'error': f"Failed to grant access: {error_msg}"
                }
                
        except Exception as e:
            return {
                'success': False,
                'error': f"Error granting record access: {str(e)}"
            }

    def _format_duration(self, seconds: int) -> str:
        """
        Convert seconds to Keeper share-record duration format.
        """
        if seconds < 3600:  # Less than 1 hour
            minutes = max(1, seconds // 60)
            return f"{minutes}mi"
        elif seconds < 86400:  # Less than 1 day
            hours = max(1, seconds // 3600)
            return f"{hours}h"
        elif seconds < 2592000:  # Less than 30 days
            days = max(1, seconds // 86400)
            return f"{days}d"
        elif seconds < 31536000:  # Less than 365 days
            months = max(1, seconds // 2592000)
            return f"{months}mo"
        else:  # 365+ days
            years = max(1, seconds // 31536000)
            return f"{years}y"
    
    def grant_folder_access(
        self,
        folder_uid: str,
        user_email: str,
        permission: PermissionLevel,
        duration_seconds: Optional[int] = 86400,
        rotate_on_expire: bool = False,
    ) -> Dict[str, Any]:
        """
        Grant access to a folder with optional time limit using share-folder command.
        """
        try:
            sync_ok, sync_error = self.sync_down()
            if sync_error:
                return {
                    'success': False,
                    'error_code': sync_error.get('error_code'),
                    'error': sync_error.get(
                        'error', 'Commander rejected sync-down'
                    ),
                }
            if not sync_ok:
                logger.warning(
                    "sync-down before share-folder did not complete cleanly; "
                    "continuing against the current Commander cache for %s",
                    folder_uid,
                )

            # Map permission level to share-folder flags
            permission_flags = []
            
            if permission == PermissionLevel.NO_PERMISSIONS:
                # No user permissions: explicitly disable both manage permissions
                permission_flags.extend(["-o", "off", "-p", "off"])
            elif permission == PermissionLevel.MANAGE_USERS:
                # Can manage users
                permission_flags.extend(["-o", "on", "-p", "off"])
            elif permission == PermissionLevel.MANAGE_RECORDS:
                # Can manage records
                permission_flags.extend(["-o", "off", "-p", "on"])
            elif permission == PermissionLevel.MANAGE_ALL:
                # Can manage both users and records
                permission_flags.extend(["-o", "on", "-p", "on"])
            
            # Build command parts
            cmd_parts = ["share-folder", folder_uid, "-e", user_email, "-a", "grant"]
            cmd_parts.extend(permission_flags)
            
            # Add time-limited access if duration is specified
            if duration_seconds is not None:
                expire_in = self._format_duration(duration_seconds)
                cmd_parts.extend(["--expire-in", expire_in])
                expires_at = datetime.now() + timedelta(seconds=duration_seconds)
                # Render in each Slack viewer's local timezone instead of server time.
                expires_at_str = format_slack_local_time(expires_at)
                # Rotate PAM credentials when the time-limited share expires.
                if rotate_on_expire:
                    cmd_parts.append("--rotate-on-expiration")
            else:
                expires_at_str = "Never (Permanent)"
            
            # Always add -f to force (skip confirmation prompts)
            cmd_parts.append("-f")
            
            # Build full command string
            command = " ".join(cmd_parts)
            
            # Execute command using async API
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {
                    'success': False,
                    'error': f"Failed to submit command: HTTP {response.status_code}"
                }
            
            result = response.json()
            request_id = result.get('request_id')
            
            if not request_id:
                return {
                    'success': False,
                    'error': "No request_id received from API"
                }
            
            # Poll for result
            result_data = self._poll_for_result(request_id, max_wait=10)
            
            if not result_data:
                return {
                    'success': False,
                    'error': "Command timed out or failed"
                }
            

            if result_data.get('http_status') == 400:
                # Check if this is actually an invitation (comes as error for share-folder)
                error_field = result_data.get('error', '')
                error_lower = error_field.lower() if error_field else ''
                
                if 'invitation has been sent' in error_lower or 'repeat this command when invitation is accepted' in error_lower:
                    # Invitation sent - user doesn't exist in vault yet
                    logger.info(f"Share invitation sent to user (not in vault yet)")
                    return {
                        'success': True,
                        'invitation_sent': True,
                        'expires_at': 'Pending Invitation',
                        'permission': permission.value,
                        'duration': 'permanent',
                        'message': 'Share invitation sent. User must accept the invitation and create a Keeper account before they can access this folder.'
                    }
                
                if permission in [PermissionLevel.MANAGE_USERS, PermissionLevel.MANAGE_RECORDS, PermissionLevel.MANAGE_ALL]:
                    return {
                        'success': False,
                        'error': "Unable to grant folder access. This user already has temporary access to this folder "
                                 "which conflicts with the selected permission level.\n\n"
                                 "First remove the user's existing access, then grant the new permission."
                    }
                else:
                    return {
                        'success': False,
                        'error': "Unable to grant folder access. This user may have conflicting access to this folder.\n\n"
                                 "First remove the user's existing access, then grant the new permission."
                    }
            
            if result_data.get('status') == 'success':
                pam_rotate_scheduled = bool(
                    rotate_on_expire
                    and duration_seconds is not None
                )
                return {
                    'success': True,
                    'expires_at': expires_at_str,
                    'permission': permission.value,
                    'duration': 'temporary' if duration_seconds else 'permanent',
                    'rotate_on_expire': pam_rotate_scheduled,
                }
            else:
                error_msg = result_data.get('message', result_data.get('error', 'Unknown error'))
                if isinstance(error_msg, list):
                    error_msg = '\n'.join(error_msg)

                error_lower = error_msg.lower()

                if (
                    "rotation must be already set" in error_lower
                    or ("rotate" in error_lower and "expiration" in error_lower and "set on the record" in error_lower)
                ):
                    return {
                        'success': False,
                        'error_code': 'pam_rotation_not_configured',
                        'error': (
                            "Rotation is not configured for this PAM User folder.\n\n"
                            "Set up rotation (Gateway + rotation settings) on the records in this folder "
                            "in the Keeper Vault first, or uncheck *Rotate credentials when access expires* "
                            "and approve again."
                        ),
                    }

                # Check for time-limited access conflict with manage permissions
                # Also catch "User share...failed" errors which indicate permission conflicts
                is_time_limited_conflict = "time-limited access" in error_msg.lower() and ("manage" in error_msg.lower() or "re-share" in error_msg.lower())
                is_user_share_failed = "user share" in error_msg.lower() and "failed" in error_msg.lower()
                
                if is_time_limited_conflict or is_user_share_failed:
                    return {
                        'success': False,
                        'error': "Unable to grant folder access. This user already has temporary access to this folder "
                                 "which conflicts with the selected permission level.\n\n"
                                 "To fix: First remove the user's existing access, then grant the new permission."
                    }
                
                return {
                    'success': False,
                    'error': f"Failed to grant access: {error_msg}"
                }
                
        except Exception as e:
            return {
                'success': False,
                'error': f"Error granting folder access: {str(e)}"
            }

    # ------------------------------------------------------------------
    # Nested Share Folder (NSF) helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _record_is_nsf(details: str) -> bool:
        """
        Return ``True`` if the ``details`` string from a record search
        result indicates a Nested Share Folder record.
        """
        if not details:
            return False
        for part in details.split(', '):
            if part.startswith('Record Category: '):
                category = part.split(': ', 1)[1].strip().lower()
                return category in ('keeperdrive', 'nested')
        return False

    @staticmethod
    def _folder_is_nsf(folder_type: str) -> bool:
        """
        Return ``True`` if a folder search result row is a Nested Share
        Folder.
        """
        if not folder_type:
            return False
        return folder_type.strip().lower() == 'nested_share_folder'

    @staticmethod
    def _nsf_invitation_pending(result_data: Dict[str, Any]) -> bool:
        """
        Detect Commander's "invitation has been sent"
        """
        message = result_data.get('message', [])
        if isinstance(message, list):
            joined = ' '.join(str(m) for m in message).lower()
        else:
            joined = str(message).lower()
        error_field = result_data.get('error', '')
        combined = f"{joined} {str(error_field).lower()}"
        return (
            'invitation has been sent' in combined
            or 'repeat this command when invitation is accepted' in combined
        )

    @staticmethod
    def _nsf_error_message(result_data: Dict[str, Any]) -> str:
        """Flatten a Commander error payload into a single string."""
        error_msg = result_data.get('message', result_data.get('error', 'Unknown error'))
        if isinstance(error_msg, list):
            error_msg = '\n'.join(str(m) for m in error_msg)
        return KeeperClient._sanitize_commander_error(error_msg)

    @staticmethod
    def _sanitize_commander_error(error_msg: Any) -> str:
        """
        Strip CLI-only guidance from a Commander error before showing.
        """
        if isinstance(error_msg, list):
            error_msg = '\n'.join(str(m) for m in error_msg)
        text = str(error_msg)
        cleaned_lines = [
            line for line in text.splitlines()
            if '--force' not in line.lower()
        ]
        return '\n'.join(cleaned_lines).strip() or text.strip()

    def _submit_and_poll(
        self, command: str, max_wait: int = 10
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """
        Submit a Commander command and poll for the result.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10,
            )
        except Exception as e:
            return None, {'success': False, 'error': f"Network error: {e}"}

        if response.status_code != 202:
            log_submit_warning(response.status_code, command.split(' ', 1)[0])
            return None, submit_error(response.status_code)

        request_id = response.json().get('request_id')
        if not request_id:
            return None, {'success': False, 'error': "No request_id received from API"}

        result_data = self._poll_for_result(request_id, max_wait=max_wait)
        if not result_data:
            # The command was accepted, so it may still complete in Commander.
            return None, {'success': False, 'error': "Command timed out or failed", 'timed_out': True}

        return result_data, None

    def grant_nsf_record_access(
        self,
        record_uid: str,
        user_email: str,
        role: NSFPermissionRole,
        duration_seconds: Optional[int] = 86400,
    ) -> Dict[str, Any]:
        """
        Share a Nested Share Folder record with a user via
        ``nsf-share-record``.
        """
        try:
            sync_ok, sync_error = self.sync_down()
            if sync_error:
                return {
                    'success': False,
                    'error_code': sync_error.get('error_code'),
                    'error': sync_error.get(
                        'error', 'Commander rejected sync-down'
                    ),
                }
            if not sync_ok:
                logger.warning(
                    "sync-down before nsf-share-record did not complete cleanly; "
                    "continuing against the current Commander cache for %s",
                    record_uid,
                )

            if role == NSFPermissionRole.TRANSFER_OWNER:
                ownership_cmd = (
                    f"nsf-share-record {record_uid} -e {user_email} -a owner -f"
                )
                result_data, submit_err = self._submit_and_poll(
                    ownership_cmd, max_wait=10
                )
                if submit_err:
                    return submit_err

                if result_data.get('status') == 'success':
                    return {
                        'success': True,
                        'expires_at': 'N/A (Ownership Transfer)',
                        'permission': role.value,
                        'duration': 'permanent',
                    }
                return {
                    'success': False,
                    'error': (
                        f"Failed to transfer ownership: "
                        f"{self._nsf_error_message(result_data)}"
                    ),
                }

            revoke_cmd = f"nsf-share-record {record_uid} -e {user_email} -a revoke -f"
            try:
                self._submit_and_poll(revoke_cmd, max_wait=5)
            except Exception as e:
                logger.debug(f"NSF record revoke skipped or failed: {e}")

            cmd_parts = [
                "nsf-share-record", record_uid,
                "-e", user_email,
                "-a", "grant",
                "-r", role.value,
            ]
            if duration_seconds is not None:
                cmd_parts.extend(["--expire-in", self._format_duration(duration_seconds)])
                expires_at = datetime.now() + timedelta(seconds=duration_seconds)
                expires_at_str = format_slack_local_time(expires_at)
                duration_label = 'temporary'
            else:
                expires_at_str = "Never (Permanent)"
                duration_label = 'permanent'

            cmd_parts.append("-f")
            result_data, submit_err = self._submit_and_poll(" ".join(cmd_parts), max_wait=10)
            if submit_err:
                return submit_err

            if self._nsf_invitation_pending(result_data):
                return {
                    'success': True,
                    'invitation_sent': True,
                    'expires_at': 'Pending Invitation',
                    'permission': role.value,
                    'duration': 'permanent',
                    'message': (
                        'Share invitation sent. User must accept the invitation and '
                        'create a Keeper account before they can access this record.'
                    ),
                }

            if result_data.get('status') == 'success':
                return {
                    'success': True,
                    'expires_at': expires_at_str,
                    'permission': role.value,
                    'duration': duration_label,
                }

            return {
                'success': False,
                'error': f"Failed to grant access: {self._nsf_error_message(result_data)}",
            }
        except Exception as e:
            return {'success': False, 'error': f"Error granting Nested Share Folder record access: {e}"}

    def grant_nsf_folder_access(
        self,
        folder_uid: str,
        user_email: str,
        role: NSFPermissionRole,
        duration_seconds: Optional[int] = 86400,
    ) -> Dict[str, Any]:
        """
        Share a Nested Share Folder with a user via ``nsf-share-folder``.
        """
        try:
            sync_ok, sync_error = self.sync_down()
            if sync_error:
                return {
                    'success': False,
                    'error_code': sync_error.get('error_code'),
                    'error': sync_error.get(
                        'error', 'Commander rejected sync-down'
                    ),
                }
            if not sync_ok:
                logger.warning(
                    "sync-down before nsf-share-folder did not complete cleanly; "
                    "continuing against the current Commander cache for %s",
                    folder_uid,
                )

            cmd_parts = [
                "nsf-share-folder", folder_uid,
                "-e", user_email,
                "-a", "grant",
                "-r", role.value,
            ]
            if duration_seconds is not None:
                cmd_parts.extend(["--expire-in", self._format_duration(duration_seconds)])
                expires_at = datetime.now() + timedelta(seconds=duration_seconds)
                expires_at_str = format_slack_local_time(expires_at)
                duration_label = 'temporary'
            else:
                expires_at_str = "Never (Permanent)"
                duration_label = 'permanent'

            result_data, submit_err = self._submit_and_poll(" ".join(cmd_parts), max_wait=10)
            if submit_err:
                return submit_err

            if self._nsf_invitation_pending(result_data):
                return {
                    'success': True,
                    'invitation_sent': True,
                    'expires_at': 'Pending Invitation',
                    'permission': role.value,
                    'duration': 'permanent',
                    'message': (
                        'Share invitation sent. User must accept the invitation and '
                        'create a Keeper account before they can access this folder.'
                    ),
                }

            if result_data.get('status') == 'success':
                return {
                    'success': True,
                    'expires_at': expires_at_str,
                    'permission': role.value,
                    'duration': duration_label,
                }

            return {
                'success': False,
                'error': f"Failed to grant access: {self._nsf_error_message(result_data)}",
            }
        except Exception as e:
            return {'success': False, 'error': f"Error granting Nested Share Folder access: {e}"}

    def create_nsf_record(
        self,
        title: str,
        login: Optional[str] = None,
        password: Optional[str] = None,
        url: Optional[str] = None,
        notes: Optional[str] = None,
        generate_password: bool = False,
        folder_uid: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Create a record inside a Nested Share Folder using
        ``nsf-record-add``.
        """
        try:
            command_parts = [
                "nsf-record-add",
                f"--title {shlex.quote(title)}",
                "--record-type login",
            ]
            if folder_uid:
                command_parts.append(f"--folder {shlex.quote(folder_uid)}")
            if notes:
                notes_for_cli = notes.replace('\n', '\\n')
                command_parts.append(f'--notes {shlex.quote(notes_for_cli)}')
            if login:
                command_parts.append(f'login={shlex.quote(login)}')
            if password:
                command_parts.append(f'password={shlex.quote(password)}')
            elif generate_password:
                command_parts.append('password=$GEN')
            if url:
                command_parts.append(f'url={shlex.quote(url)}')
            command_parts.append("-f")

            result_data, submit_err = self._submit_and_poll(
                " ".join(command_parts), max_wait=30
            )
            if submit_err:
                return submit_err

            if result_data.get('status') != 'success':
                return {
                    'success': False,
                    'error': f"Failed to create record: {self._nsf_error_message(result_data)}",
                }

            record_uid = self._extract_uid_from_create_response(result_data, title)
            if record_uid:
                return {
                    'success': True,
                    'record_uid': record_uid,
                    'title': title,
                    'is_nsf': True,
                    'password': (password if password else ('$GEN' if generate_password else None)),
                }
            logger.warning("nsf-record-add reported success but UID could not be parsed")
            return {
                'success': True,
                'record_uid': 'Unknown',
                'title': title,
                'is_nsf': True,
                'note': 'Record created but UID could not be retrieved.',
            }
        except Exception as e:
            logger.error(f"Exception in create_nsf_record: {e}", exc_info=True)
            return {'success': False, 'error': f"Error creating Nested Share Folder record: {e}"}

    @staticmethod
    def _extract_uid_from_create_response(
        result_data: Dict[str, Any], title: str
    ) -> Optional[str]:
        uid = result_data.get('uid') or result_data.get('record_uid')
        if uid:
            return uid

        data = result_data.get('data')
        if isinstance(data, dict):
            uid = data.get('uid') or data.get('record_uid')
            if uid:
                return uid
        elif isinstance(data, str) and len(data.strip()) == 22:
            return data.strip()

        message = result_data.get('message', '')
        if isinstance(message, list):
            message = '\n'.join(str(m) for m in message)
        match = re.search(r'[A-Za-z0-9_-]{22}', str(message))
        if match:
            return match.group(0)

        return None

    def _poll_for_result(self, request_id: str, max_wait: int = 15) -> Optional[Dict[str, Any]]:
        """
        Poll for async command result till got the result.
        """
        import time
        
        poll_interval = 0.5 
        max_poll_interval = 2.0 
        elapsed = 0
        
        while elapsed < max_wait:
            try:
                # Poll the result endpoint
                response = self.session.get(
                    f'{self.base_url}/result/{request_id}',
                    timeout=5
                )
                
                if response.status_code == 200:
                    result = response.json()
                    status = result.get('status')
                    
                    if status == 'success':
                        return result
                    elif status == 'error':
                        # Check both 'error' and 'message' fields
                        error_msg = result.get('error') or result.get('message', 'Unknown error')
                        logger.error(f"Command failed: {error_msg}")
                        return result
                    elif status in ['pending', 'running']:
                        # Still processing, continue polling
                        pass
                    else:
                        logger.warning(f"Unknown status: {status}")
                else:
                    if response.status_code == 202:
                        logger.debug("Async command still processing, waiting...")
                    elif response.status_code in (400, 500):
                        # Error responses - return immediately with error details
                        logger.error(f"Poll returned {response.status_code} - returning error immediately")
                        try:
                            error_response = response.json()
                            error_response['http_status'] = response.status_code
                            return error_response
                        except:
                            return {
                                'status': 'error',
                                'error': f'Server error ({response.status_code})',
                                'http_status': response.status_code
                            }
                    else:
                        logger.warning(f"Poll returned status {response.status_code}")
                        try:
                            logger.debug(f"Poll response body: {response.text}")
                        except:
                            pass
                
                # Wait before next poll
                time.sleep(poll_interval)
                elapsed += poll_interval
                poll_interval = min(poll_interval * 1.5, max_poll_interval)
                
            except Exception as e:
                logger.error(f"Error polling for result: {e}")
                return None
        
        logger.warning(f"Polling timed out after {max_wait} seconds")
        return None
    
    def _parse_search_records_results(
        self,
        result_data: Dict,
        limit: int,
        for_one_time_share: bool = False,
    ) -> List[KeeperRecord]:
        """
        Parse search command results for records, including Nested
        Share Folder detection so downstream UI can pick the right
        share flow.

        """
        records = []
        
        try:
            data = result_data.get('data', [])

            if not isinstance(data, list):
                logger.debug(f"Unexpected data format: {type(data)}")
                return records
            
            logger.debug(f"Got {len(data)} records from search")
            
            for item in data:
                if not isinstance(item, dict):
                    continue
                
                uid = item.get('uid', '')
                title = item.get('name', '')
                record_type = 'login'
                notes = ''
                
                # `details` example coming from Commander:
                # "Type: login, Description: test@gmail.com, Record Category: Nested"
                details = item.get('details', '')
                if details:
                    parts = details.split(', ')
                    for part in parts:
                        if part.startswith('Type: '):
                            record_type = part.replace('Type: ', '').strip()
                        elif part.startswith('Description: '):
                            notes = part.replace('Description: ', '').strip()

                record_is_nsf = self._record_is_nsf(details)

                if for_one_time_share:
                    if is_pam_record_type(record_type):
                        logger.debug(
                            f"Skipping record {uid}: PAM type {record_type!r} "
                            f"is not supported by one-time-share"
                        )
                        continue
                    if record_is_nsf:
                        logger.debug(
                            f"Skipping record {uid}: Nested Share Folder "
                            f"records are not supported by one-time-share"
                        )
                        continue

                if uid and title:
                    records.append(KeeperRecord(
                        uid=uid,
                        title=title,
                        record_type=record_type,
                        notes=notes,
                        is_nsf=record_is_nsf,
                    ))
                    
                    if len(records) >= limit:
                        break
            
            return records
            
        except Exception as e:
            logger.error(f"Error parsing search records results: {e}")
            import traceback
            traceback.print_exc()
            return records
    
    def _parse_search_folders_results(self, result_data: Dict, limit: int) -> List[KeeperFolder]:
        """
        Parse search command results for shared folders, including
        Nested Share Folder detection so the UI can route to the NSF
        share flow.
        """
        folders = []
        
        try:
            data = result_data.get('data', [])

            if not isinstance(data, list):
                logger.debug(f"Unexpected data format: {type(data)}")
                return folders
            
            logger.debug(f"Got {len(data)} folders from search")
            
            for item in data:
                if not isinstance(item, dict):
                    continue
                
                uid = item.get('uid', '')
                name = item.get('name', '')
                folder_type = item.get('type', 'shared_folder')

                if uid and name:
                    folders.append(KeeperFolder(
                        uid=uid,
                        name=name,
                        folder_type=folder_type,
                        is_nsf=self._folder_is_nsf(folder_type),
                    ))
                    
                    if len(folders) >= limit:
                        break
            
            return folders
            
        except Exception as e:
            logger.error(f"Error parsing search folders results: {e}")
            import traceback
            traceback.print_exc()
            return folders
    
    def create_one_time_share(
        self,
        record_uid: str,
        duration_seconds: Optional[int] = 86400,
        editable: bool = False
    ) -> Dict[str, Any]:
        """
        Create a one-time share link for a record.
        """
        try:
            # Format duration for Keeper Commander
            if duration_seconds is None:
                expire_in = "7d"  # Default: 7 days for permanent-like access
            else:
                expire_in = self._format_duration(duration_seconds)
            
            # Build command - use 'create' subcommand with -e flag and optional --editable
            editable_flag = " --editable" if editable else ""
            command = f"one-time-share create{editable_flag} {record_uid} -e {expire_in}"
            
            logger.debug(f"Creating one-time share: {command}")
            
            # Execute command using async API
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {
                    'success': False,
                    'error': f"Failed to submit command: HTTP {response.status_code}"
                }
            
            result = response.json()
            request_id = result.get('request_id')
            
            if not request_id:
                return {
                    'success': False,
                    'error': "No request_id received from API"
                }
            
            # Poll for result
            result_data = self._poll_for_result(request_id, max_wait=30)
            
            if not result_data:
                return {
                    'success': False,
                    'error': "Command timed out or failed"
                }
            
            if result_data.get('status') == 'success':
                # Calculate expiration time
                if duration_seconds:
                    expires_at = datetime.now() + timedelta(seconds=duration_seconds)
                    # Render in each Slack viewer's local timezone instead of server time.
                    expires_at_str = format_slack_local_time(expires_at)
                else:
                    expires_at_str = "Never (7 days default)"
                
                # Extract share URL from response
                # Expected format from docs: "URL : https://keepersecurity.com/vault/share#..."
                share_url = None
                
                # Try structured fields first
                share_url = result_data.get('url') or result_data.get('share_url') or result_data.get('link')
                
                # If not found, parse from message output
                if not share_url and 'message' in result_data:
                    message = result_data.get('message')
                    
                    # Handle message as string (direct URL) - this is the common format
                    if isinstance(message, str):
                        # Check if the entire message is a URL
                        if message.startswith('http'):
                            share_url = message
                        else:
                            # Try to extract URL from text
                            url_match = re.search(r'https://[^\s]+', message)
                            if url_match:
                                share_url = url_match.group(0)
                    
                    # Handle message as list (array of strings)
                    elif isinstance(message, list):
                        for msg in message:
                            # Look for "URL : https://..." pattern from Keeper output
                            if 'URL' in str(msg) and 'https://' in str(msg):
                                url_match = re.search(r'https://keepersecurity\.com/vault/share[^\s]+', str(msg))
                                if url_match:
                                    share_url = url_match.group(0)
                                    break
                        
                        # If still not found, try generic URL extraction as fallback
                        if not share_url:
                            for msg in message:
                                if 'https://' in str(msg):
                                    url_match = re.search(r'(https://[^\s]+)', str(msg))
                                    if url_match:
                                        share_url = url_match.group(1)
                                        break
                
                if not share_url:
                    return {
                        'success': False,
                        'error': "Share link created but URL not found in response",
                        'raw_response': result_data
                    }
                
                return {
                    'success': True,
                    'share_url': share_url,
                    'expires_at': expires_at_str,
                    'duration': expire_in
                }
            else:
                error_msg = result_data.get('message', 'Unknown error')
                if isinstance(error_msg, list):
                    error_msg = '\n'.join(error_msg)
                return {
                    'success': False,
                    'error': f"Failed to create one-time share: {error_msg}"
                }
                
        except Exception as e:
            return {
                'success': False,
                'error': f"Error creating one-time share: {str(e)}"
            }
    
    def create_record(
        self,
        title: str,
        login: Optional[str] = None,
        password: Optional[str] = None,
        url: Optional[str] = None,
        notes: Optional[str] = None,
        generate_password: bool = False,
        self_destruct_duration: Optional[str] = None,
        folder_uid: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Create a new record in Keeper vault using the 'record-add' command.
        Optionally place it in a specific folder via folder_uid.
        """
        try:
            # Build the record-add command
            command_parts = ["record-add"]
            
            if folder_uid:
                command_parts.append(f"--folder {shlex.quote(folder_uid)}")
            
            # Add record type (lowercase, space-separated, no quotes)
            command_parts.append('--record-type login')
            command_parts.append(f"--title {shlex.quote(title)}")

            if notes:
                notes_for_cli = notes.replace('\n', '\\n')
                command_parts.append(f'--notes {shlex.quote(notes_for_cli)}')
            
            # Self-destruct (space-separated, no quotes on duration).
            if self_destruct_duration:
                sd_seconds = parse_duration_to_seconds(self_destruct_duration)
                sd_value = (
                    self._format_duration(sd_seconds)
                    if sd_seconds is not None
                    else self_destruct_duration
                )
                command_parts.append(f'--self-destruct {sd_value}')

            if login:
                command_parts.append(f'login={shlex.quote(login)}')
            
            if password:
                command_parts.append(f'password={shlex.quote(password)}')
            elif generate_password:
                command_parts.append('password=$GEN')
            
            if url:
                command_parts.append(f'url={shlex.quote(url)}')
            
            command = " ".join(command_parts)

            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {
                    'success': False,
                    'error': f"Failed to submit command: HTTP {response.status_code}"
                }
            
            result = response.json()
            request_id = result.get('request_id')
            
            if not request_id:
                return {
                    'success': False,
                    'error': "No request_id received from API"
                }
            
            # Poll for result
            result_data = self._poll_for_result(request_id, max_wait=20)
            
            if not result_data:
                return {
                    'success': False,
                    'error': "Command timed out or failed"
                }
            
            if result_data.get('status') == 'success':
                logger.info("Record created successfully, searching for UID...")
                logger.debug(f"record-add response: {result_data}")
                
                # Try to extract UID directly from record-add response
                record_uid = result_data.get('uid') or result_data.get('record_uid')
                
                # Check message/data fields for UID
                if not record_uid:
                    data = result_data.get('data')
                    if isinstance(data, dict):
                        record_uid = data.get('uid') or data.get('record_uid')
                    elif isinstance(data, str):
                        record_uid = data.strip() if len(data.strip()) == 22 else None
                
                # Check message field for UID pattern
                if not record_uid:
                    message = result_data.get('message', '')
                    if isinstance(message, list):
                        message = '\n'.join(message)
                    
                    import re
                    uid_match = re.search(r'[A-Za-z0-9_-]{22}', message)
                    if uid_match:
                        record_uid = uid_match.group(0)
                        logger.debug(f"Extracted UID from message: {record_uid}")
                
                # Fallback: search for the record by title
                if not record_uid:
                    import time
                    time.sleep(2)
                    
                    try:
                        search_response = self.session.post(
                            f'{self.base_url}/executecommand-async',
                            json={"command": f'search {shlex.quote(title)} --format=json'},
                            timeout=10
                        )
                        
                        if search_response.status_code == 202:
                            search_request_id = search_response.json().get('request_id')
                            if search_request_id:
                                search_result = self._poll_for_result(search_request_id, max_wait=15)
                                logger.debug(f"Search result: {search_result}")
                                
                                if search_result and search_result.get('status') == 'success':
                                    search_data = search_result.get('data', [])
                                    if search_data and len(search_data) > 0:
                                        newest_record = search_data[0]
                                        record_uid = newest_record.get('uid') or newest_record.get('record_uid')
                    except Exception as search_error:
                        logger.error(f"Failed to search for created record: {search_error}")
                
                if record_uid:
                    generated_password = None
                    if generate_password and not password:
                        generated_password = "$GEN"
                    return {
                        'success': True,
                        'record_uid': record_uid,
                        'password': generated_password or password,
                        'title': title,
                        'self_destruct': bool(self_destruct_duration),
                        'self_destruct_duration': self_destruct_duration
                    }
                
                logger.warning("Record created but UID not found via search")
                return {
                    'success': True,
                    'record_uid': 'Unknown',
                    'title': title,
                    'note': 'Record created but UID could not be retrieved.'
                }
            else:
                # Commander surfaces policy/validation failures
                error_msg = result_data.get('error') or result_data.get('message') or 'Unknown error'
                error_msg = self._sanitize_commander_error(error_msg)
                return {
                    'success': False,
                    'error': f"Failed to create record: {error_msg}"
                }
                
        except Exception as e:
            logger.error(f"Exception in create_record: {e}")
            import traceback
            traceback.print_exc()
            return {
                'success': False,
                'error': f"Error creating record: {str(e)}"
            }
    
    def get_user_teams(self, user_email: str) -> List[str]:
        """
        Return the Keeper team names that ``user_email`` belongs to, using
        ``list-team -v --format json``. Used by multi-channel approver routing
        to pick the requester's team approval channel.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "list-team -v --format json"},
                timeout=10
            )

            if response.status_code != 202:
                logger.error(f"Failed to submit list-team command: {response.status_code}")
                return []

            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for list-team")
                return []

            result_data = self._poll_for_result(request_id, max_wait=20)

            if not result_data:
                logger.warning("list-team command timed out")
                return []

            if result_data.get('status') == 'error':
                logger.error(f"list-team failed: {result_data.get('message', 'Unknown error')}")
                return []

            data = result_data.get('data', [])
            if not isinstance(data, list):
                logger.debug(f"Unexpected list-team data format: {type(data)}")
                return []

            email_lower = user_email.strip().lower()
            teams: List[str] = []
            for item in data:
                if not isinstance(item, dict):
                    continue
                members = item.get('Member', []) or []
                members_lower = {str(m).strip().lower() for m in members if m}
                if email_lower in members_lower:
                    name = item.get('Name', '')
                    if name:
                        teams.append(str(name).strip())

            logger.debug(f"User {user_email} belongs to teams: {teams}")
            return teams

        except Exception as e:
            logger.error(f"Exception fetching user teams: {e}", exc_info=True)
            return []

    def get_user_shared_folders(self, user_email: str) -> List[Dict[str, Any]]:
        """
        Filters the report to only return folders where the user appears in the sharing list.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "share-report -f --format=json"},
                timeout=10
            )

            if response.status_code != 202:
                logger.error(f"Failed to submit share-report command: {response.status_code}")
                return []

            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for share-report")
                return []

            result_data = self._poll_for_result(request_id, max_wait=30)

            if not result_data:
                logger.warning("share-report command timed out")
                return []

            status = result_data.get('status')
            if status == 'error':
                error_msg = result_data.get('message', 'Unknown error')
                logger.error(f"share-report failed: {error_msg}")
                return []

            if status == 'success':
                data = result_data.get('data', [])
                if isinstance(data, list):
                    seen_uids = set()
                    folders = []
                    for item in data:
                        if not isinstance(item, dict):
                            continue
                        shared_to = item.get('Shared To', '')
                        if shared_to.lower() != user_email.lower():
                            continue
                        uid = item.get('Folder UID', '')
                        name = item.get('Folder Name', '')
                        # ``Type`` from share-report is the source of truth for
                        # Classic vs NSF at the top level: "Nested Share Folder"
                        # -> NSF (nsf-record-add); anything else (e.g. "Shared
                        # Folder") -> Classic (record-add).
                        folder_type = item.get('Type', 'Shared Folder')
                        is_nsf = folder_type.strip().lower() == 'nested share folder'
                        if uid and name and uid not in seen_uids:
                            seen_uids.add(uid)
                            folders.append({
                                'uid': uid,
                                'name': name,
                                'type': folder_type,
                                'is_nsf': is_nsf,
                            })
                    logger.debug(
                        f"Retrieved {len(folders)} shared folder(s) for {user_email} "
                        f"(filtered from {len(data)} total entries)"
                    )
                    return folders

            return []

        except Exception as e:
            logger.error(f"Exception fetching user shared folders: {e}", exc_info=True)
            return []

    def list_subfolders(self, shared_folder_uid: str) -> List[Dict[str, Any]]:
        """
        List all subfolders (including nested) inside a shared folder
        """
        try:
            command = f"tree -s -v {shlex.quote(shared_folder_uid)}"
            
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                logger.error(f"Failed to submit tree command: {response.status_code}")
                return []
            
            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for tree command")
                return []
            
            result_data = self._poll_for_result(request_id, max_wait=20)
            
            if not result_data:
                logger.warning("tree command timed out")
                return []
            
            status = result_data.get('status')
            if status == 'error':
                error_msg = result_data.get('message', 'Unknown error')
                logger.error(f"tree command failed: {error_msg}")
                return []
            
            if status == 'success':
                data = result_data.get('data', {})
                tree_items = data.get('tree', []) if isinstance(data, dict) else []
                subfolders = []
                for item in tree_items:
                    if not isinstance(item, dict):
                        continue
                    uid = item.get('uid', '')
                    name = item.get('name', '')
                    path = item.get('path', name)

                    is_nsf = '[nested share folder]' in name.lower()
                    if uid and name:
                        subfolders.append({
                            'uid': uid,
                            'name': name,
                            'path': path,
                            'level': item.get('level', 0),
                            'type': item.get('type', 'folder'),
                            'is_nsf': is_nsf,
                        })
                logger.debug(f"Retrieved {len(subfolders)} subfolder(s) for {shared_folder_uid}")
                return subfolders
            
            return []
            
        except Exception as e:
            logger.error(f"Exception listing subfolders: {e}", exc_info=True)
            return []
    
    def sync_down(self) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Pull the latest vault state into Commander Service Mode's local cache
        so records / folders created in the Keeper web UI (or any other
        client) become searchable from the Slack app without waiting for
        Commander's background sync interval.

        Returns a ``(success, error)`` tuple. ``error`` is ``None`` unless
        Commander rejected the submit with HTTP 401 / 403 (or another
        non-202 status), in which case it matches ``submit_error()``'s shape
        so callers can DM / banner the admin with the same actionable
        guidance used elsewhere.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "sync-down"},
                timeout=10,
            )

            if response.status_code != 202:
                log_submit_warning(response.status_code, "sync-down")
                return False, submit_error(response.status_code)

            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for sync-down")
                return False, None

            # Vault sync-down can be slow on large vaults; give it room.
            result_data = self._poll_for_result(request_id, max_wait=45)

            if not result_data:
                logger.warning("sync-down command timed out")
                return False, None

            status = result_data.get('status')
            if status == 'error':
                error_msg = result_data.get('message', 'Unknown error')
                logger.error(f"sync-down failed: {error_msg}")
                return False, None

            if status == 'success':
                logger.ok("Vault synced from server")
                return True, None

            return False, None

        except Exception as e:
            logger.error(f"Exception in sync_down: {e}", exc_info=True)
            return False, None

    def sync_pedm_data(self) -> bool:
        """
        Sync PEDM data from server.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "epm sync-down"},
                timeout=10
            )
            
            if response.status_code != 202:
                logger.error(f"Failed to submit PEDM sync command: {response.status_code}")
                return False
            
            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for PEDM sync")
                return False
            
            # Poll for result
            result_data = self._poll_for_result(request_id, max_wait=30)
            
            if not result_data:
                logger.warning("PEDM sync command timed out")
                return False
            
            status = result_data.get('status')
            if status == 'error':
                error_msg = result_data.get('message', 'Unknown error')
                logger.error(f"PEDM sync failed: {error_msg}")
                return False
            
            if status == 'success':
                logger.ok("PEDM data synced from server")
                return True
            
            return False
            
        except Exception as e:
            logger.error(f"Exception syncing PEDM data: {e}")
            return False
    
    def get_pending_pedm_requests(self) -> Optional[List[Dict[str, Any]]]:
        """
        Get pending PEDM approval requests.
        """
        try:
            sync_success = self.sync_pedm_data()
            
            if not sync_success:
                logger.warning("PEDM sync failed, attempting to list anyway...")

            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "epm approval list --type pending --format=json"},
                timeout=10
            )
            
            if response.status_code != 202:
                logger.error(f"Failed to submit PEDM list command: {response.status_code}")
                return None
            
            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for PEDM list")
                return None
            
            result_data = self._poll_for_result(request_id, max_wait=30)
            
            if not result_data:
                logger.warning("PEDM list command timed out")
                return None
            
            status = result_data.get('status')
            if status == 'error':
                error_msg = result_data.get('message', 'Unknown error')
                logger.error(f"PEDM command failed: {error_msg}")
                return None
            
            if status == 'success':
                data = result_data.get('data')
                
                # Handle None (no PEDM feature or no requests)
                if data is None:
                    logger.debug("No PEDM data returned (feature may not be enabled)")
                    return []
                
                if isinstance(data, list):
                    logger.debug(f"Retrieved {len(data)} pending PEDM request(s)")
                    return data
                else:
                    logger.error(f"Unexpected PEDM data type: {type(data)}")
                    return None
            
            return None 
            
        except Exception as e:
            logger.error(f"Exception fetching PEDM requests: {e}", exc_info=True)
            return None
    
    def approve_pedm_request(self, approval_uid: str) -> Dict[str, Any]:
        """
        Approve a PEDM request.
        """
        try:
            command = f"epm approval action --approve {approval_uid}"
            
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {'success': False, 'error': f"HTTP {response.status_code}"}
            
            request_id = response.json().get('request_id')
            if not request_id:
                return {'success': False, 'error': "No request_id"}
            
            result_data = self._poll_for_result(request_id, max_wait=10)
            
            if result_data and result_data.get('status') == 'success':
                return {'success': True}
            else:
                error = result_data.get('error') if result_data else None
                if not error:
                    error = result_data.get('message', 'Unknown error') if result_data else 'Timeout'
                
                # Check if this is the "already processed" error
                if error and ("does not exist or cannot be modified" in error or 
                              "Approval request does not exist" in error):
                    return {
                        'success': False, 
                        'error': error,
                        'already_processed': True
                    }
                
                return {'success': False, 'error': error}
                
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def deny_pedm_request(self, approval_uid: str) -> Dict[str, Any]:
        """
        Deny a PEDM request.
        """
        try:
            command = f"epm approval action --deny {approval_uid}"
            logger.info(f"Denying PEDM request: {approval_uid}")
            
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {'success': False, 'error': f"HTTP {response.status_code}"}
            
            request_id = response.json().get('request_id')
            if not request_id:
                return {'success': False, 'error': "No request_id"}
            
            result_data = self._poll_for_result(request_id, max_wait=10)
            
            if result_data and result_data.get('status') == 'success':
                return {'success': True}
            else:
                error = result_data.get('error') if result_data else None
                if not error:
                    error = result_data.get('message', 'Unknown error') if result_data else 'Timeout'
                
                # Check if this is the "already processed" error
                if error and ("does not exist or cannot be modified" in error or 
                              "Approval request does not exist" in error):
                    return {
                        'success': False, 
                        'error': error,
                        'already_processed': True
                    }
                
                return {'success': False, 'error': error}
                
        except Exception as e:
            return {'success': False, 'error': str(e)}

    def get_pending_device_approvals(self) -> List[Dict[str, Any]]:
        """
        Get pending device approval requests.
        """
        try:
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": "device-approve --reload --format=json"},
                timeout=10
            )
            
            if response.status_code != 202:
                logger.error(f"Failed to submit device-approve command: {response.status_code}")
                return []
            
            request_id = response.json().get('request_id')
            if not request_id:
                logger.error("No request_id received for device-approve")
                return []
            
            result_data = self._poll_for_result(request_id, max_wait=30)
            
            if not result_data:
                logger.warning("Device approval command timed out")
                return []
            
            status = result_data.get('status')
            if status == 'error':
                error_msg = result_data.get('message', 'Unknown error')
                logger.error(f"Device approval command failed: {error_msg}")
                return []
            
            if status == 'success':
                data = result_data.get('data')
                
                # Handle None (no pending device approvals)
                if data is None:
                    logger.debug("No pending device approvals")
                    return []
                
                if isinstance(data, list):
                    logger.debug(f"Retrieved {len(data)} pending device approval(s)")
                    return data
                else:
                    logger.error(f"Unexpected device approval data type: {type(data)}")
                    return []
            
            return []
            
        except Exception as e:
            logger.error(f"Exception fetching device approvals: {e}")
            import traceback
            traceback.print_exc()
            return []
    
    def approve_device(self, device_id: str) -> Dict[str, Any]:
        """
        Approve a device request.
        """
        try:
            command = f"device-approve --approve {device_id}"
            logger.info(f"Approving device: {device_id}")
            
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {'success': False, 'error': f"HTTP {response.status_code}"}
            
            request_id = response.json().get('request_id')
            if not request_id:
                return {'success': False, 'error': "No request_id"}
            
            result_data = self._poll_for_result(request_id, max_wait=10)
            
            if result_data and result_data.get('status') == 'success':
                message = result_data.get('message', '')
                # Check if device was already handled (approved/denied elsewhere)
                if 'no pending devices' in message.lower():
                    logger.warning(f"Device {device_id} was already processed")
                    return {'success': False, 'already_handled': True, 'error': 'This device request was already processed'}
                logger.ok(f"Device {device_id} approved successfully")
                return {'success': True}
            else:
                error = result_data.get('message', 'Unknown error') if result_data else 'Timeout'
                return {'success': False, 'error': error}
                
        except Exception as e:
            logger.error(f"Exception approving device: {e}")
            return {'success': False, 'error': str(e)}
    
    def deny_device(self, device_id: str) -> Dict[str, Any]:
        """
        Deny a device request.
        """
        try:
            command = f"device-approve --deny {device_id}"
            logger.info(f"Denying device: {device_id}")
            
            response = self.session.post(
                f'{self.base_url}/executecommand-async',
                json={"command": command},
                timeout=10
            )
            
            if response.status_code != 202:
                return {'success': False, 'error': f"HTTP {response.status_code}"}
            
            request_id = response.json().get('request_id')
            if not request_id:
                return {'success': False, 'error': "No request_id"}
            
            result_data = self._poll_for_result(request_id, max_wait=10)
            
            if result_data and result_data.get('status') == 'success':
                message = result_data.get('message', '')
                # Check if device was already handled (approved/denied elsewhere)
                if 'no pending devices' in message.lower():
                    logger.warning(f"Device {device_id} was already processed")
                    return {'success': False, 'already_handled': True, 'error': 'This device request was already processed'}
                logger.ok(f"Device {device_id} denied successfully")
                return {'success': True}
            else:
                error = result_data.get('message', 'Unknown error') if result_data else 'Timeout'
                return {'success': False, 'error': error}
                
        except Exception as e:
            logger.error(f"Exception denying device: {e}")
            return {'success': False, 'error': str(e)}

    # ------------------------------------------------------------------
    # KeeperPAM Workflow
    # ------------------------------------------------------------------

    # Text Commander returns when a flow was already approved/denied/cancelled.
    # Errors that clearly mean the flow can no longer be approved/denied.
    _PAM_WORKFLOW_ALREADY_PROCESSED_HINTS = (
        'no longer pending',
        'not pending',
        # "The flow needs to have AC_APPROVAL condition to be approved or
        # denied. Current conditions are []": the approval step is finished.
        'ac_approval condition',
    )

    # Vaguer errors that usually mean the same, but could also be unrelated
    # (e.g. "record not found"). Callers must not treat the request as
    # resolved on these alone; the poller confirms against the pending list.
    _PAM_WORKFLOW_MAYBE_PROCESSED_HINTS = (
        'not found',
        'does not exist',
        'already',
    )

    _PAM_WORKFLOW_CONFIG_TTL_SEC = 300

    # Commander runs commands one at a time, so approve/deny can queue behind
    # the background ``pam workflow pending`` poll.
    _PAM_WORKFLOW_ACTION_WAIT_SEC = 60

    @staticmethod
    def _positional_uid(uid: str) -> str:
        """
        Quote a UID used as the last, positional argument of a Commander command.

        Keeper UIDs can start with ``-``, which Commander's argument parser
        would read as an option (the command then fails with a usage error).
        ``--`` marks the end of the options, so such UIDs are passed after it.
        """
        quoted = shlex.quote(uid)
        return f"-- {quoted}" if uid.startswith('-') else quoted

    @staticmethod
    def _command_output_text(result_data: Dict[str, Any]) -> str:
        """Return the text output of a Commander result (``message`` may be a str or a list)."""
        message = result_data.get('message') if result_data else None
        if isinstance(message, list):
            return '\n'.join(str(m) for m in message)
        return str(message or '')

    @staticmethod
    def _normalize_pam_approvers(raw_approvers: Any, flow_uid: str) -> List[Dict[str, Any]]:
        """
        Normalize the ``approvers`` list of a ``pam workflow pending
        --include-approvers`` entry to ``[{'email', 'escalation'}]``.

        Only individual (``type: user``) approvers are supported; other
        entries are logged and skipped.
        """
        approvers: List[Dict[str, Any]] = []
        seen = set()
        for item in raw_approvers or []:
            if not isinstance(item, dict):
                continue
            kind = str(item.get('type') or '').strip().lower()
            email = str(item.get('email') or '').strip().lower()
            if kind != 'user' or '@' not in email:
                logger.warning(f"PAM workflow {flow_uid}: unsupported approver entry skipped: {item}")
                continue
            if email in seen:
                continue
            seen.add(email)
            approvers.append({'email': email, 'escalation': bool(item.get('escalation', False))})
        return approvers

    @classmethod
    def _normalize_pam_request(cls, raw: Dict[str, Any]) -> Dict[str, Any]:
        """Map a ``pam workflow pending`` entry to the fields the app uses."""
        flow_uid = str(raw.get('flow_uid') or '').strip()
        try:
            approvals_needed = max(int(raw.get('approvals_needed') or 1), 1)
        except (TypeError, ValueError):
            approvals_needed = 1
        try:
            approvals_received = int(raw.get('approvals_received') or 0)
        except (TypeError, ValueError):
            approvals_received = 0
        return {
            'flow_uid': flow_uid,
            'requested_by': str(raw.get('requested_by') or '').strip(),
            'record_uid': str(raw.get('record_uid') or '').strip(),
            'record_name': raw.get('record_name') or raw.get('record_uid') or 'Unknown record',
            'reason': raw.get('reason'),
            'ticket': raw.get('ticket'),
            'duration': raw.get('duration'),
            'started_on': raw.get('started_on'),
            'expires_on': raw.get('expires_on'),
            'escalated': bool(raw.get('escalated', False)),
            'approvals_needed': approvals_needed,
            'approvals_received': approvals_received,
            'approvers': cls._normalize_pam_approvers(raw.get('approvers'), flow_uid),
        }

    def get_pending_pam_workflow_requests(self) -> Optional[List[Dict[str, Any]]]:
        """
        Get pending PAM workflow requests, including each request's approvers
        (``pam workflow pending --include-approvers --format=json``).

        Returns ``None`` on API failure/timeout and ``[]`` when nothing is
        pending, so the poller can tell the two apart.
        """
        try:
            result_data, error = self._submit_and_poll(
                "pam workflow pending --include-approvers --format=json", max_wait=30
            )
            if error:
                logger.error(f"PAM workflow pending failed: {error.get('error')}")
                return None
            if result_data.get('status') != 'success':
                error_msg = result_data.get('error') or result_data.get('message') or 'Unknown error'
                logger.error(f"PAM workflow pending failed: {error_msg}")
                return None

            data = result_data.get('data')
            if data is None:
                return []
            if isinstance(data, dict):
                data = data.get('requests') or []
            if not isinstance(data, list):
                logger.error(f"Unexpected PAM workflow pending data type: {type(data)}")
                return None

            requests_list = [
                self._normalize_pam_request(item)
                for item in data
                if isinstance(item, dict) and item.get('flow_uid')
            ]
            logger.debug(f"Retrieved {len(requests_list)} pending PAM workflow request(s)")
            return requests_list
        except Exception as e:
            logger.error(f"Exception fetching PAM workflow requests: {e}", exc_info=True)
            return None

    @staticmethod
    def _parse_pam_workflow_read(text: str) -> Dict[str, Any]:
        """
        Parse the text output of ``pam workflow read <record_uid>``.

        Only individual approvers (``N. User: <email>``) are supported; other
        approver lines are logged and skipped.
        """
        def _value(label: str) -> Optional[str]:
            match = re.search(rf'^\s*{re.escape(label)}\s*:\s*(.+?)\s*$', text, re.MULTILINE | re.IGNORECASE)
            return match.group(1) if match else None

        def _yes(label: str) -> bool:
            return (_value(label) or '').strip().lower() == 'yes'

        approvers: List[str] = []
        in_approvers = False
        for line in text.splitlines():
            stripped = line.strip()
            if re.match(r'^Approvers\s*\(\d+\)\s*:', stripped, re.IGNORECASE):
                in_approvers = True
                continue
            if not in_approvers:
                continue
            if not stripped:
                continue
            item = re.match(r'^\d+\.\s*(\w+)\s*:\s*(.+)$', stripped)
            if not item:
                # End of the approvers section
                in_approvers = False
                continue
            kind, value = item.group(1).lower(), item.group(2).strip()
            if kind == 'user' and '@' in value:
                approvers.append(value.lower())
            else:
                logger.warning(f"PAM workflow: unsupported approver entry skipped: {stripped}")

        try:
            approvals_needed = int(_value('Approvals needed') or 1)
        except ValueError:
            approvals_needed = 1

        return {
            'record_name': _value('Record'),
            'approvals_needed': max(approvals_needed, 1),
            'checkout_required': _yes('Check-in/out required'),
            'access_duration': _value('Access duration'),
            'timer_starts': _value('Timer starts'),
            'reason_required': _yes('Reason required'),
            'ticket_required': _yes('Ticket required'),
            'mfa_required': _yes('MFA required'),
            'approvers': approvers,
        }

    def get_pam_workflow_config(self, record_uid: str, use_cache: bool = True) -> Optional[Dict[str, Any]]:
        """
        Get a record's workflow configuration (approvers, approvals needed,
        access duration) from ``pam workflow read``. Cached per record.
        """
        import time

        cache = self._pam_workflow_config_cache
        cached = cache.get(record_uid)
        if use_cache and cached and time.time() - cached[0] < self._PAM_WORKFLOW_CONFIG_TTL_SEC:
            return cached[1]

        try:
            result_data, error = self._submit_and_poll(
                f"pam workflow read {self._positional_uid(record_uid)}", max_wait=20
            )
            if error:
                logger.error(f"PAM workflow read failed for {record_uid}: {error.get('error')}")
                return None
            if result_data.get('status') != 'success':
                error_msg = result_data.get('error') or result_data.get('message') or 'Unknown error'
                logger.error(f"PAM workflow read failed for {record_uid}: {error_msg}")
                return None

            text = self._command_output_text(result_data)
            wf_config = self._parse_pam_workflow_read(text)
            cache[record_uid] = (time.time(), wf_config)
            return wf_config
        except Exception as e:
            logger.error(f"Exception reading PAM workflow config for {record_uid}: {e}", exc_info=True)
            return None

    def get_service_account_email(self) -> Optional[str]:
        """Resolve the Commander login email via ``whoami`` (best effort)."""
        try:
            result_data, error = self._submit_and_poll("whoami", max_wait=10)
            if error or not result_data or result_data.get('status') != 'success':
                return None
            text = self._command_output_text(result_data)
            match = re.search(r'^\s*User\s*:\s*(\S+@\S+)\s*$', text, re.MULTILINE | re.IGNORECASE)
            return match.group(1).lower() if match else None
        except Exception as e:
            logger.debug(f"Could not resolve service account email: {e}")
            return None

    def _pam_workflow_action(self, command: str, flow_uid: str, action: str) -> Dict[str, Any]:
        """
        Run a ``pam workflow approve/deny`` command and normalize the result.

        ``timed_out`` means Commander accepted the command but did not answer
        in time: it may still have been applied, so callers must not treat it
        as a failure.
        """
        try:
            result_data, error = self._submit_and_poll(command, max_wait=self._PAM_WORKFLOW_ACTION_WAIT_SEC)
            if error:
                if error.get('timed_out'):
                    logger.warning(f"PAM workflow {action} for {flow_uid} not confirmed in time; awaiting confirmation")
                return error
            if result_data.get('status') == 'success':
                logger.ok(f"PAM workflow request {flow_uid} {action}")
                return {'success': True}

            error_msg = self._sanitize_commander_error(
                result_data.get('error') or result_data.get('message') or 'Unknown error'
            )
            lowered = error_msg.lower()
            if any(hint in lowered for hint in self._PAM_WORKFLOW_ALREADY_PROCESSED_HINTS):
                return {'success': False, 'error': error_msg, 'already_processed': True}
            if any(hint in lowered for hint in self._PAM_WORKFLOW_MAYBE_PROCESSED_HINTS):
                return {'success': False, 'error': error_msg, 'maybe_processed': True}
            return {'success': False, 'error': error_msg}
        except Exception as e:
            logger.error(f"Exception running PAM workflow {action} for {flow_uid}: {e}")
            return {'success': False, 'error': str(e)}

    def approve_pam_workflow_request(self, flow_uid: str) -> Dict[str, Any]:
        """Approve a PAM workflow request (``pam workflow approve``)."""
        command = f"pam workflow approve --format=json {self._positional_uid(flow_uid)}"
        return self._pam_workflow_action(command, flow_uid, "approved")

    def deny_pam_workflow_request(self, flow_uid: str, reason: Optional[str] = None) -> Dict[str, Any]:
        """Deny a PAM workflow request (``pam workflow deny``), with an optional reason."""
        command = "pam workflow deny --format=json"
        if reason:
            # Attached form (-r<value>) so a reason starting with "-" is not read as an option
            command += f" -r{shlex.quote(reason)}"
        command += f" {self._positional_uid(flow_uid)}"
        return self._pam_workflow_action(command, flow_uid, "denied")

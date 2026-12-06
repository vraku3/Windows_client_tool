"""API keys live in Windows Credential Manager, never in config.json.

Until 2026-12-06 the VirusTotal key was read from `virustotal.api_key` in
`%APPDATA%\\WindowsTweaker\\config.json` -- plain text, in a file backed up
and synced with the rest of the profile -- and nothing in Settings could set
it, though three panes told the user to "set it in settings". TreeSize's
remote targets already keep their passwords in Credential Manager
(`modules.treesize.targets.credential_store`); this does the same for keys.

- `vt_api_key(config)` reads the vault first. A key still in config.json is
  MIGRATED: written to the vault, read back, and only then removed from the
  config. If the vault refuses (policy, no pywin32) the config key keeps
  working and stays where it is -- losing the key would be worse.
- `set_vt_api_key(config, key)` stores or (empty key) forgets it, and always
  clears the plain-text copy once the vault has the answer.

The vault is module state so tests swap in a fake (tests/conftest.py does,
for every test): no test may write to the machine's real credential store.
"""
from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger(__name__)

VT_TARGET = "WinClientTool/VirusTotal"
VT_CONFIG_KEY = "virustotal.api_key"


class _WinCredVault:
    def read(self, target: str) -> Optional[str]:
        import pywintypes
        import win32cred
        try:
            entry = win32cred.CredRead(target, win32cred.CRED_TYPE_GENERIC, 0)
        except pywintypes.error as exc:
            if exc.winerror == 1168:          # ERROR_NOT_FOUND: nothing stored
                return None
            raise
        return bytes(entry.get("CredentialBlob") or b"").decode("utf-16-le")

    def write(self, target: str, secret: str) -> None:
        import win32cred
        win32cred.CredWrite({
            "Type": win32cred.CRED_TYPE_GENERIC,
            "TargetName": target,
            "UserName": "api-key",
            "CredentialBlob": secret.encode("utf-16-le"),
            "Persist": win32cred.CRED_PERSIST_LOCAL_MACHINE,
        }, 0)

    def erase(self, target: str) -> None:
        import pywintypes
        import win32cred
        try:
            win32cred.CredDelete(target, win32cred.CRED_TYPE_GENERIC, 0)
        except pywintypes.error as exc:
            if exc.winerror != 1168:
                raise


_VAULT = _WinCredVault()


def _config_key(config) -> str:
    if config is None:
        return ""
    return (config.get(VT_CONFIG_KEY, "") or "").strip()


def _drop_config_key(config) -> None:
    if config is None or not hasattr(config, "set"):
        return
    config.set(VT_CONFIG_KEY, "")
    save = getattr(config, "save", None)
    if callable(save):
        save()


def vt_api_key(config) -> str:
    """The VirusTotal key, or "" when none is set."""
    try:
        stored = _VAULT.read(VT_TARGET)
    except Exception:                                   # noqa: BLE001
        logger.warning("Credential Manager read refused; using config.json key",
                       exc_info=True)
        return _config_key(config)
    if stored:
        return stored
    legacy = _config_key(config)
    if legacy:
        try:
            _VAULT.write(VT_TARGET, legacy)
            if _VAULT.read(VT_TARGET) == legacy:
                _drop_config_key(config)
                logger.info("VirusTotal key moved from config.json to Credential Manager")
            else:
                logger.warning("VirusTotal key read back differently; kept in config.json")
        except Exception:                               # noqa: BLE001
            logger.warning("Could not move the VirusTotal key to Credential "
                           "Manager; it stays in config.json", exc_info=True)
    return legacy


def has_vt_api_key(config) -> bool:
    return bool(vt_api_key(config))


def set_vt_api_key(config, key: str) -> bool:
    """Store `key` (or forget it when empty). True when the vault agreed."""
    key = (key or "").strip()
    try:
        if key:
            _VAULT.write(VT_TARGET, key)
            ok = _VAULT.read(VT_TARGET) == key
        else:
            _VAULT.erase(VT_TARGET)
            ok = _VAULT.read(VT_TARGET) is None
    except Exception:                                   # noqa: BLE001
        logger.warning("Credential Manager refused the VirusTotal key", exc_info=True)
        return False
    if ok:
        _drop_config_key(config)
    return ok


NO_KEY_MESSAGE = ("No VirusTotal API key is set. Add it in Settings (Ctrl+,); "
                  "it is kept in Windows Credential Manager.")

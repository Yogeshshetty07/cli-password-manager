"""
Vault Manager: encrypted credential storage with CRUD, search, export/import.
"""

import os
import json
import uuid
import shutil
from datetime import datetime
from typing import Optional, List, Dict, Any

from crypto_engine import encrypt_data, decrypt_data, AuthenticationError, generate_recovery_key


class VaultEntry:
    """Represents a single credential entry in the vault."""

    def __init__(
        self,
        title: str,
        username: str,
        password: str,
        url: str = "",
        category: str = "General",
        notes: str = "",
        entry_id: Optional[str] = None,
        created_at: Optional[str] = None,
        updated_at: Optional[str] = None,
    ):
        now = datetime.now().isoformat()
        self.id = entry_id or uuid.uuid4().hex[:8]
        self.title = title
        self.username = username
        self.password = password
        self.url = url
        self.category = category
        self.notes = notes
        self.created_at = created_at or now
        self.updated_at = updated_at or now

    def to_dict(self) -> Dict[str, str]:
        return {
            "id": self.id,
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "category": self.category,
            "notes": self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, str]) -> "VaultEntry":
        return cls(
            title=d["title"],
            username=d["username"],
            password=d["password"],
            url=d.get("url", ""),
            category=d.get("category", "General"),
            notes=d.get("notes", ""),
            entry_id=d.get("id"),
            created_at=d.get("created_at"),
            updated_at=d.get("updated_at"),
        )

    def __repr__(self) -> str:
        return f"VaultEntry(id={self.id!r}, title={self.title!r}, user={self.username!r})"


class VaultManager:
    """Manages the encrypted password vault file."""

    DEFAULT_DIR = os.path.join(os.path.expanduser("~"), ".pyvault")
    DEFAULT_FILE = "vault.enc"

    def __init__(self, vault_path: Optional[str] = None):
        if vault_path:
            self.vault_path = vault_path
        else:
            self.vault_path = os.path.join(self.DEFAULT_DIR, self.DEFAULT_FILE)

        self._entries: List[Dict[str, str]] = []
        self._master_password: Optional[str] = None
        self._unlocked: bool = False

    # ── State helpers ──────────────────────────────────────────────────

    def vault_exists(self) -> bool:
        """Check whether the vault file already exists on disk."""
        return os.path.isfile(self.vault_path)

    @property
    def is_unlocked(self) -> bool:
        return self._unlocked

    def _require_unlock(self) -> None:
        if not self._unlocked:
            raise RuntimeError("Vault is locked. Unlock it first with your master password.")

    # ── Lifecycle ──────────────────────────────────────────────────────

    def create_vault(self, master_password: str) -> str:
        """
        Create a brand-new encrypted vault.

        Returns:
            A recovery key string the user should save offline.
        """
        if self.vault_exists():
            raise FileExistsError(f"Vault already exists at {self.vault_path}")

        os.makedirs(os.path.dirname(self.vault_path), exist_ok=True)

        recovery_key = generate_recovery_key()
        vault_data = {
            "entries": [],
            "recovery_key_hash": recovery_key,  # stored for reference
            "created_at": datetime.now().isoformat(),
        }

        encrypted = encrypt_data(vault_data, master_password)
        with open(self.vault_path, "w", encoding="utf-8") as f:
            json.dump(encrypted, f, indent=2)

        # Auto-unlock after creation
        self._entries = []
        self._master_password = master_password
        self._unlocked = True

        return recovery_key

    def unlock(self, master_password: str) -> bool:
        """
        Decrypt vault and load entries into memory.

        Raises:
            AuthenticationError: If the master password is wrong.
            FileNotFoundError: If vault file doesn't exist.
        """
        if not self.vault_exists():
            raise FileNotFoundError(f"No vault found at {self.vault_path}")

        with open(self.vault_path, "r", encoding="utf-8") as f:
            encrypted = json.load(f)

        data = decrypt_data(encrypted, master_password)
        self._entries = data.get("entries", [])
        self._master_password = master_password
        self._unlocked = True
        return True

    def lock(self) -> None:
        """Clear sensitive data from memory."""
        self._entries = []
        self._master_password = None
        self._unlocked = False

    def _save(self) -> None:
        """Re-encrypt and persist the current state to disk."""
        self._require_unlock()

        # Auto-backup before overwrite
        if self.vault_exists():
            backup_path = self.vault_path + ".bak"
            shutil.copy2(self.vault_path, backup_path)

        vault_data = {
            "entries": self._entries,
            "updated_at": datetime.now().isoformat(),
        }

        encrypted = encrypt_data(vault_data, self._master_password)
        with open(self.vault_path, "w", encoding="utf-8") as f:
            json.dump(encrypted, f, indent=2)

    # ── CRUD ───────────────────────────────────────────────────────────

    def add_entry(
        self,
        title: str,
        username: str,
        password: str,
        url: str = "",
        category: str = "General",
        notes: str = "",
    ) -> VaultEntry:
        """Add a new credential entry and persist."""
        self._require_unlock()
        entry = VaultEntry(title=title, username=username, password=password,
                           url=url, category=category, notes=notes)
        self._entries.append(entry.to_dict())
        self._save()
        return entry

    def get_entry(self, identifier: str) -> Optional[VaultEntry]:
        """Find entry by id or title (case-insensitive)."""
        self._require_unlock()
        identifier_lower = identifier.lower()
        for e in self._entries:
            if e["id"] == identifier or e["title"].lower() == identifier_lower:
                return VaultEntry.from_dict(e)
        return None

    def get_all_entries(self) -> List[VaultEntry]:
        """Return all vault entries."""
        self._require_unlock()
        return [VaultEntry.from_dict(e) for e in self._entries]

    def search_entries(self, query: str) -> List[VaultEntry]:
        """Search across title, username, category, notes, and url."""
        self._require_unlock()
        q = query.lower()
        results = []
        for e in self._entries:
            searchable = " ".join([
                e.get("title", ""),
                e.get("username", ""),
                e.get("category", ""),
                e.get("notes", ""),
                e.get("url", ""),
            ]).lower()
            if q in searchable:
                results.append(VaultEntry.from_dict(e))
        return results

    def update_entry(self, identifier: str, **kwargs) -> Optional[VaultEntry]:
        """Update specific fields of an entry."""
        self._require_unlock()
        identifier_lower = identifier.lower()
        for i, e in enumerate(self._entries):
            if e["id"] == identifier or e["title"].lower() == identifier_lower:
                for key, value in kwargs.items():
                    if key in e and value is not None:
                        e[key] = value
                e["updated_at"] = datetime.now().isoformat()
                self._entries[i] = e
                self._save()
                return VaultEntry.from_dict(e)
        return None

    def delete_entry(self, identifier: str) -> bool:
        """Remove an entry by id or title."""
        self._require_unlock()
        identifier_lower = identifier.lower()
        for i, e in enumerate(self._entries):
            if e["id"] == identifier or e["title"].lower() == identifier_lower:
                self._entries.pop(i)
                self._save()
                return True
        return False

    def get_categories(self) -> List[str]:
        """Return unique sorted category names."""
        self._require_unlock()
        cats = set(e.get("category", "General") for e in self._entries)
        return sorted(cats)

    # ── Export / Import ────────────────────────────────────────────────

    def export_vault(self, export_path: str) -> bool:
        """Export the encrypted vault file to a specified path."""
        self._require_unlock()
        shutil.copy2(self.vault_path, export_path)
        return True

    def import_vault(self, import_path: str, master_password: str) -> int:
        """
        Import entries from another vault file and merge non-duplicates.

        Returns:
            Count of newly imported entries.
        """
        self._require_unlock()

        with open(import_path, "r", encoding="utf-8") as f:
            encrypted = json.load(f)

        data = decrypt_data(encrypted, master_password)
        import_entries = data.get("entries", [])

        existing_titles = {e["title"].lower() for e in self._entries}
        count = 0
        for entry in import_entries:
            if entry["title"].lower() not in existing_titles:
                entry["id"] = uuid.uuid4().hex[:8]  # new id to avoid collisions
                self._entries.append(entry)
                existing_titles.add(entry["title"].lower())
                count += 1

        if count > 0:
            self._save()
        return count

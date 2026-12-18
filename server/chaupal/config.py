"""Settings, read from environment variables so they can change without editing code."""

import os
from dataclasses import dataclass


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    # Where the SQLite database lives.
    db_path: str = "chaupal.db"
    # Shown to clients in the relay information document (NIP-11).
    name: str = "Chaupal"
    description: str = "A campus square on Nostr. Anyone can read; only members can post."
    # Lets anyone become a member through POST /api/join. Handy on your own computer;
    # a real deployment would turn it off and verify people some other way.
    open_join: bool = True
    # Messages bigger than this are refused.
    max_message_bytes: int = 64 * 1024
    # The most events one filter can ask for.
    max_limit: int = 500
    # Events dated further than this in the future are refused.
    max_future_seconds: int = 15 * 60
    transparency_backdate_threshold_seconds: int = 300
    transparency_checkpoint_seconds: int = 60
    transparency_checkpoint_entries: int = 100

    # Comma-separated hex public keys. No admins unless explicitly configured.
    admins: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            admins=frozenset(
                key.strip().lower()
                for key in os.getenv("CHAUPAL_ADMINS", "").split(",")
                if key.strip()
            ),
            db_path=os.environ.get("CHAUPAL_DB", cls.db_path),
            name=os.environ.get("CHAUPAL_NAME", cls.name),
            description=os.environ.get("CHAUPAL_DESCRIPTION", cls.description),
            open_join=_flag("CHAUPAL_OPEN_JOIN", cls.open_join),
            max_message_bytes=int(
                os.environ.get("CHAUPAL_MAX_MESSAGE_BYTES", cls.max_message_bytes)
            ),
            max_limit=int(os.environ.get("CHAUPAL_MAX_LIMIT", cls.max_limit)),
            max_future_seconds=int(
                os.environ.get("CHAUPAL_MAX_FUTURE_SECONDS", cls.max_future_seconds)
            ),
            transparency_backdate_threshold_seconds=int(
                os.getenv(
                    "CHAUPAL_TRANSPARENCY_BACKDATE_SECONDS",
                    cls.transparency_backdate_threshold_seconds,
                )
            ),
            transparency_checkpoint_seconds=int(
                os.getenv(
                    "CHAUPAL_TRANSPARENCY_CHECKPOINT_SECONDS", cls.transparency_checkpoint_seconds
                )
            ),
            transparency_checkpoint_entries=int(
                os.getenv(
                    "CHAUPAL_TRANSPARENCY_CHECKPOINT_ENTRIES", cls.transparency_checkpoint_entries
                )
            ),
        )

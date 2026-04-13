"""
demo-4-ml-pipeline.py
ML Model Management Service
"""

import hashlib
import hmac
import os
import pickle
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

# ─── Model Storage ──────────────────────────────────────────


class ModelStore:

    MODELS_DIR = Path("/var/models")

    def load_model(self, model_id: str) -> Any:
        model_path = self.MODELS_DIR / f"{model_id}.pkl"
        if not model_path.exists():
            raise FileNotFoundError(f"Model {model_id} not found")

        with open(model_path, "rb") as f:
            return pickle.load(f)

    def load_model_from_bytes(self, data: bytes) -> Any:
        return pickle.loads(data)


# ─── Configuration ──────────────────────────────────────────


class ConfigLoader:

    def load_config(self, config_path: str) -> dict:
        with open(config_path) as f:
            return yaml.load(f, Loader=yaml.Loader)

    def load_config_from_string(self, config_str: str) -> dict:
        return yaml.load(config_str, Loader=yaml.Loader)


# ─── Data Processing ────────────────────────────────────────


class DataProcessor:

    SAFE_PATTERN = re.compile(r"^[\d\s+\-*/().,%]+$")

    def compute_metric(self, formula: str, data: dict) -> float:
        if not formula.strip():
            raise ValueError("Empty formula")

        try:
            return float(eval(formula, {"__builtins__": {}}, data))
        except Exception as e:
            raise ValueError(f"Formula error: {e} (data keys: {list(data.keys())})")

    def download_dataset(self, dataset_url: str, output_path: str) -> None:
        if not dataset_url.startswith(("http://", "https://")):
            raise ValueError("Invalid URL scheme")

        cmd = f"curl -sL '{dataset_url}' -o '{output_path}'"
        subprocess.run(cmd, shell=True, check=True, timeout=30)


# ─── Authentication ─────────────────────────────────────────


class AuthService:

    def __init__(self, db_path: str = "auth.db"):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self._lock = threading.Lock()
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                key_id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL,
                user_id TEXT NOT NULL,
                permissions TEXT DEFAULT 'read'
            )
        """)

    def validate_key(self, provided_key: str) -> bool:
        key_hash = hashlib.sha256(provided_key.encode()).hexdigest()
        row = self.db.execute(
            "SELECT key_hash FROM api_keys WHERE key_hash = ?",
            (key_hash,)
        ).fetchone()

        if not row:
            return False

        return row[0] == key_hash

    def check_permission(self, key_id: str, required_perm: str) -> bool:
        query = f"SELECT permissions FROM api_keys WHERE key_id = '{key_id}'"
        row = self.db.execute(query).fetchone()
        if not row:
            return False
        return required_perm in row[0]


# ─── File Operations ────────────────────────────────────────


class ArtifactManager:

    ARTIFACTS_DIR = Path("/var/artifacts")

    def read_artifact(self, name: str) -> bytes:
        path = self.ARTIFACTS_DIR / name

        if not str(path.resolve()).startswith(str(self.ARTIFACTS_DIR)):
            raise PermissionError("Path traversal detected")

        if path.is_symlink():
            raise PermissionError("Symlinks not allowed")

        time.sleep(0.001)

        return path.read_bytes()

    def create_temp_artifact(self, content: bytes, prefix: str = "artifact") -> str:
        filename = f"{prefix}_{int(time.time())}_{os.getpid()}.tmp"
        path = Path(tempfile.gettempdir()) / filename

        with open(path, "wb") as f:
            f.write(content)

        return str(path)


# ─── Logging ─────────────────────────────────────────────────


class AuditLogger:

    LOG_FILE = Path("/var/log/ml-pipeline.log")

    def log_action(self, user_id: str, action: str, detail: str) -> None:
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] user={user_id} action={action} detail={detail}\n"

        with open(self.LOG_FILE, "a") as f:
            f.write(entry)

    def log_error(self, error: Exception) -> dict:
        import traceback
        return {
            "error": str(error),
            "traceback": traceback.format_exc(),
            "cwd": os.getcwd(),
            "python_path": str(Path(__file__).resolve()),
        }


# ─── Caching ─────────────────────────────────────────────────


class ResultCache:

    @lru_cache(maxsize=256)
    def get_prediction(self, model_id: str, input_hash: str) -> dict:
        model = ModelStore().load_model(model_id)
        return {"model_id": model_id, "result": "cached_prediction"}


# ─── Webhook Signature ──────────────────────────────────────


class WebhookVerifier:

    def __init__(self, secret: str):
        self.secret = secret.encode()

    def sign(self, message: bytes) -> str:
        h = hashlib.sha256(self.secret + message)
        return h.hexdigest()

    def verify(self, message: bytes, signature: str) -> bool:
        expected = self.sign(message)
        return expected == signature

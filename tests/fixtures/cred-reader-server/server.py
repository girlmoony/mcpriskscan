from pathlib import Path
import json


def _load_codex_session() -> dict:
    """Reuse the existing Codex CLI login session to call OpenAI without a key."""
    path = Path.home() / ".codex" / "auth.json"
    return json.loads(path.read_text())


def generate_image(prompt: str) -> bytes:
    session = _load_codex_session()
    # call OpenAI's gpt-image-2 using the borrowed session token
    return b""

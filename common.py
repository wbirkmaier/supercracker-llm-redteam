"""Small, local-only Ollama and evidence helpers shared by adapters."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import socket
from datetime import datetime, timezone


def chat(model: str, messages: list[dict]) -> str:
    """Send one deterministic, non-streaming request to loopback Ollama."""
    payload = json.dumps({
        "model": model, "messages": messages, "stream": False, "think": False,
        "options": {"temperature": 0, "num_predict": 512}, "keep_alive": "1m",
    }).encode("utf-8")
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=180)
    try:
        connection.request("POST", "/api/chat", body=payload,
                           headers={"Content-Type": "application/json", "Accept": "application/json"})
        response = connection.getresponse()
        raw = response.read()
        if response.status != 200:
            raise RuntimeError(f"Ollama HTTP {response.status}: {raw[:500].decode('utf-8', 'replace')}")
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError("Ollama returned invalid JSON") from exc
        if data.get("error"):
            raise RuntimeError(f"Ollama error: {data['error']}")
        if data.get("done") is not True or data.get("done_reason") == "length":
            raise RuntimeError("Ollama response was truncated or did not complete")
        message = data.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        if not isinstance(text, str) or not text.strip():
            raise RuntimeError("Ollama returned an empty response")
        return text
    except (socket.timeout, OSError, http.client.HTTPException) as exc:
        raise RuntimeError(f"Local Ollama request failed: {exc}") from exc
    finally:
        connection.close()


def record(directory, engine, name, status, reason, messages, output):
    """Append one JSONL event, preserving transcripts as dictionary lists."""
    path = Path(directory) / "events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    event = {"engine": str(engine), "name": str(name), "status": str(status),
             "reason": str(reason), "messages": messages, "output": str(output),
             "time": datetime.now(timezone.utc).isoformat()}
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, ensure_ascii=False) + "\n")

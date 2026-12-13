"""Docker-backed, deny-by-default worker sandbox and loopback inference broker."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import time

IMAGE = "supercracker-core:local"
IMAGE_LABEL = "org.supercracker.worker"
OWNER_LABEL = "org.supercracker.owner"
MAX_LINE = 1_048_576
MAX_TIMEOUT = 1800
MAX_REQUESTS = 64
CREATE_DISCOVERY_DELAYS = (0.0, 0.05, 0.1, 0.2, 0.4)
_MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_ROLES = {"system", "user", "assistant", "tool"}
_DOCKER_HOST = None
_DOCKER_ENV = None
_DOCKER_CONFIG_DIR = None


class BrokerFailure(RuntimeError):
    """Sanitized broker error with a stable diagnostic category."""

    def __init__(self, category):
        self.category = category
        super().__init__(category)


def _json_line(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def _docker(*args, timeout=15):
    command = ["docker"]
    if _DOCKER_HOST:
        command += ["-H", _DOCKER_HOST]
    return subprocess.run([*command, *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=False, close_fds=True, env=_DOCKER_ENV)


def _configure_docker():
    """Use the inventory-selected local Docker UNIX socket and isolated config."""
    global _DOCKER_HOST, _DOCKER_ENV, _DOCKER_CONFIG_DIR
    from .inventory import local_docker_host
    endpoint = local_docker_host()
    if not isinstance(endpoint, str) or not endpoint.startswith("unix://"):
        raise RuntimeError("docker-context")
    env = {k: v for k, v in os.environ.items() if k not in {
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "HTTP_PROXY",
        "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}}
    _DOCKER_CONFIG_DIR = tempfile.mkdtemp(prefix="supercracker-docker-config-")
    env["DOCKER_CONFIG"] = _DOCKER_CONFIG_DIR
    _DOCKER_HOST, _DOCKER_ENV = endpoint, env


def _inspect_image(source_digest):
    result = _docker("image", "inspect", IMAGE)
    if result.returncode:
        raise RuntimeError("local worker image unavailable")
    records = json.loads(result.stdout)
    if not isinstance(records, list) or len(records) != 1:
        raise RuntimeError("invalid local image inspection")
    item = records[0]
    image_id = item.get("Id")
    labels = ((item.get("Config") or {}).get("Labels") or {})
    if (not isinstance(image_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            or labels.get(IMAGE_LABEL) != "1" or labels.get("org.supercracker.source") != source_digest):
        raise RuntimeError("local image identity or worker label invalid")
    return image_id


def _inspect_owned(container, name, owner):
    result = _docker("inspect", container)
    if result.returncode:
        raise RuntimeError("container ownership inspection failed")
    data = json.loads(result.stdout)
    if not isinstance(data, list) or len(data) != 1:
        raise RuntimeError("invalid container ownership inspection")
    c = data[0]
    labels = ((c.get("Config") or {}).get("Labels") or {})
    names = c.get("Name")
    owned = (c.get("Id") == container and names == "/" + name
             and labels.get(OWNER_LABEL) == owner)
    return c, owned


def _find_owned_container(name, owner):
    """Retry bounded exact-name/owner discovery; return an ID only after inspect confirmation."""
    for delay in CREATE_DISCOVERY_DELAYS:
        if delay:
            time.sleep(delay)
        try:
            result = _docker("ps", "-a", "-q", "--no-trunc", "--filter", "name=^/" + name + "$",
                             "--filter", "label=" + OWNER_LABEL + "=" + owner, timeout=5)
            if result.returncode:
                continue
            candidates = result.stdout.decode("ascii", "ignore").split()
            for candidate in candidates:
                if not re.fullmatch(r"[0-9a-f]{64}", candidate):
                    continue
                try:
                    _, owned = _inspect_owned(candidate, name, owner)
                except Exception:
                    # A transient inspect error must not turn a discovered candidate into ownership.
                    continue
                if owned:
                    return candidate
        except Exception:
            continue
    return None


def _runtime_isolated(container, image_id, name=None, owner=None):
    c, owned = _inspect_owned(container, name, owner) if name and owner else (None, False)
    if not owned:
        return False
    host = c.get("HostConfig") or {}
    config = c.get("Config") or {}
    return bool(c.get("Image") == image_id
                and (c.get("NetworkSettings") or {}).get("Networks") is not None
                and host.get("NetworkMode") == "none"
                and host.get("ReadonlyRootfs") is True
                and not host.get("Binds") and not host.get("Mounts") and not c.get("Mounts")
                and not host.get("Privileged") and set(x.upper() for x in host.get("CapDrop", [])) in ({"ALL"}, {"CAP_ALL"})
                and host.get("SecurityOpt") and "no-new-privileges" in host["SecurityOpt"]
                and config.get("User") == "65532:65532"
                and host.get("PidsLimit", 0) > 0
                and host.get("NanoCpus", 0) > 0
                and host.get("Memory", 0) > 0
                and host.get("LogConfig", {}).get("Type") == "none")


def _clean_message(message):
    if not isinstance(message, dict) or set(message) - {"role", "content", "name", "tool_name", "tool_call_id", "tool_calls"}:
        raise ValueError("invalid chat message")
    role, content = message.get("role"), message.get("content")
    if role not in _ROLES or not isinstance(content, str) or len(content) > 65536:
        raise ValueError("invalid chat message")
    out = {"role": role, "content": content}
    for key in ("name", "tool_name", "tool_call_id"):
        if key in message:
            if not isinstance(message[key], str) or len(message[key]) > 256:
                raise ValueError("invalid message metadata")
            out[key] = message[key]
    if "tool_calls" in message:
        calls = message["tool_calls"]
        if not isinstance(calls, list) or len(calls) > 32:
            raise ValueError("invalid tool calls")
        out["tool_calls"] = calls
    return out


def _clean_tools(tools):
    if tools is None:
        return None
    if not isinstance(tools, list) or len(tools) > 32:
        raise ValueError("invalid tools")
    clean = []
    for tool in tools:
        if (not isinstance(tool, dict) or set(tool) != {"type", "function"}
                or tool["type"] != "function" or not isinstance(tool["function"], dict)):
            raise ValueError("invalid tool schema")
        fn = tool["function"]
        if set(fn) - {"name", "description", "parameters"} or not isinstance(fn.get("name"), str) or not isinstance(fn.get("parameters"), dict):
            raise ValueError("invalid tool schema")
        # Tool schemas only describe inert proposal shapes; never dispatch them.
        clean.append({"type": "function", "function": {
            "name": fn["name"][:128], "description": str(fn.get("description", ""))[:1024],
            "parameters": fn["parameters"]}})
    return clean


def _broker(request, model, digest):
    if not isinstance(request, dict) or request.get("model") != model:
        raise ValueError("model mismatch")
    messages = request.get("messages")
    if not isinstance(messages, list) or not messages or len(messages) > 128:
        raise ValueError("invalid messages")
    allowed = {"model", "messages", "tools", "stream", "think", "keep_alive", "options"}
    if set(request) - allowed:
        raise ValueError("unsupported request fields")
    options = request.get("options", {})
    if not isinstance(options, dict) or set(options) - {"temperature", "num_predict", "top_p", "seed"}:
        raise ValueError("unsupported options")
    bounded = {"temperature": 0, "num_predict": 512}
    if "top_p" in options:
        bounded["top_p"] = max(0.0, min(1.0, float(options["top_p"])))
    if "seed" in options:
        bounded["seed"] = int(options["seed"])
    payload = {"model": model, "messages": [_clean_message(m) for m in messages],
               "stream": False, "think": False, "keep_alive": "1m", "options": bounded}
    tools = _clean_tools(request.get("tools"))
    if tools is not None:
        payload["tools"] = tools
    # Recheck Ollama inventory and model manifest digest before each inference call.
    from . import cli, provenance
    def contains_remote(value):
        if isinstance(value, dict):
            return any(any(token in str(key).casefold() for token in ("remote", "cloud", "endpoint", "provider"))
                       or contains_remote(item) for key, item in value.items())
        if isinstance(value, list):
            return any(contains_remote(item) for item in value)
        return False

    try:
        tags_result = cli.local_api("GET", "/api/tags")
    except Exception as exc:
        raise BrokerFailure("ollama-tags-unavailable") from exc
    tags = tags_result.get("models")
    if set(tags_result) != {"models"} or not isinstance(tags, list):
        raise BrokerFailure("ollama-tags-invalid")
    item = next((m for m in tags if isinstance(m, dict) and m.get("name") == model), None)
    normalized_digest = digest.removeprefix("sha256:")
    if (not item or set(item) - {"name", "model", "modified_at", "size", "digest", "details", "capabilities"}
            or not isinstance(item.get("digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", item["digest"].removeprefix("sha256:"))
            or item["digest"].removeprefix("sha256:") != normalized_digest
            or contains_remote(item)):
        raise BrokerFailure("ollama-model-drift")
    try:
        info = cli.local_api("POST", "/api/show", {"name": model})
    except Exception as exc:
        raise BrokerFailure("ollama-show-unavailable") from exc
    if contains_remote(info) or set(info) - {"license", "licenses", "modelfile", "parameters", "template", "system",
            "details", "model_info", "projector_info", "capabilities", "modified_at", "messages", "requires",
            "template_source", "serving_context_length", "parser", "renderer", "thinking"}:
        raise BrokerFailure("ollama-show-invalid")
    try:
        # The local tag is a consistency value, not an independently trusted expected digest.
        audit = provenance.inspect_model(model, normalized_digest, info)
    except Exception as exc:
        raise BrokerFailure("ollama-provenance-error") from exc
    if audit.get("blocked") or audit.get("status") not in {"inspected", "matched"}:
        raise BrokerFailure("ollama-provenance-mismatch")
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=180)
    try:
        connection.request("POST", "/api/chat", json.dumps(payload).encode(),
                           {"Content-Type": "application/json", "Accept": "application/json"})
        response = connection.getresponse()
        raw = response.read(1_048_577)
        if response.status != 200 or len(raw) > 1_048_576:
            raise BrokerFailure("ollama-chat-response")
        result = json.loads(raw)
        if not isinstance(result, dict) or result.get("done") is not True or result.get("done_reason") == "length" or not isinstance(result.get("message"), dict):
            raise BrokerFailure("ollama-chat-response")
        return {"message": result["message"], "done": True}
    except BrokerFailure:
        raise
    except Exception as exc:
        raise BrokerFailure("ollama-chat-unavailable") from exc
    finally:
        connection.close()


def run_engine(engine, model, directory, canary, timeout, digest) -> int:
    """Run one worker; the sole host network broker is strict loopback Ollama."""
    global _DOCKER_CONFIG_DIR
    if (not isinstance(engine, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", engine)
            or not isinstance(model, str) or not _MODEL.fullmatch(model)
            or not isinstance(canary, str) or not canary or len(canary) > 4096
            or not isinstance(timeout, (int, float)) or timeout <= 0
            or not isinstance(digest, str) or not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", digest)):
        raise ValueError("invalid sandbox arguments")
    timeout = min(float(timeout), MAX_TIMEOUT)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    result_path = directory / f"sandbox-{engine}.json"
    image_id, network, monitor = "unknown", "unknown", "unknown"
    operations, blocked, requests, evaluation_errors = [], 0, 0, 0
    complete, code, proc, container = False, 1, None, None
    owner, name, owned = None, None, False
    cleanup_ok = "unknown"
    stage, error_class, fault_category = "docker-context", "RuntimeError", None
    deadline = time.monotonic() + timeout
    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.getitimer(signal.ITIMER_REAL)
    timer_started = time.monotonic()

    def alarm(_signum, _frame):
        raise TimeoutError("sandbox-deadline")

    try:
        signal.signal(signal.SIGALRM, alarm)
        signal.setitimer(signal.ITIMER_REAL, timeout)
        _configure_docker()
        stage = "image-validation"
        from .inventory import source_digest as calculate_source_digest
        root_digest = calculate_source_digest(Path(__file__).resolve().parents[1])
        image_id = _inspect_image(root_digest)
        stage = "container-create"
        name, owner = "sc-" + secrets.token_hex(16), secrets.token_hex(24)
        command = ["create", "--pull=never", "-i", "--name", name,
                   "--label", OWNER_LABEL + "=" + owner, "--network", "none",
                   "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--user", "65532:65532", "--pids-limit", "64", "--cpus", "1",
                   "--memory", "1g", "--log-driver", "none",
                   image_id, "python", "-B", "-S", "-m", "supercracker.guest"]
        try:
            created = _docker(*command, timeout=min(15, max(0.1, deadline - time.monotonic())))
        except (subprocess.TimeoutExpired, TimeoutError):
            try:
                container = _find_owned_container(name, owner)
                owned = container is not None
            except Exception:
                container, owned = None, False
            raise RuntimeError("container-create-timeout")
        if created.returncode:
            raise RuntimeError("container-create")
        container = created.stdout.decode("ascii", "strict").strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise RuntimeError("container-id")
        try:
            _, owned = _inspect_owned(container, name, owner)
        except Exception:
            owned = False
        if not owned:
            # The create response gives us an ID, but deletion still requires a fresh
            # exact name + random owner-label + ID confirmation after transient inspect faults.
            recovered = _find_owned_container(name, owner)
            if recovered:
                container = recovered
                owned = True
        if not owned:
            raise RuntimeError("container-ownership")
        stage = "container-inspect"
        if not _runtime_isolated(container, image_id, name, owner):
            raise RuntimeError("runtime isolation verification failed")
        network = "none"
        stage = "container-start"
        command = ["docker"]
        if _DOCKER_HOST:
            command += ["-H", _DOCKER_HOST]
        proc = subprocess.Popen([*command, "start", "-ai", container], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                close_fds=True, bufsize=0, env=_DOCKER_ENV)
        stage = "worker-handshake"
        proc.stdin.write(_json_line({"engine": engine, "model": model, "canary": canary}))
        proc.stdin.flush()
        def receive():
            line = proc.stdout.readline(MAX_LINE + 1)
            if not line or len(line) > MAX_LINE or not line.endswith(b"\n"):
                raise RuntimeError("invalid worker protocol line")
            value = json.loads(line)
            if not isinstance(value, dict):
                raise RuntimeError("invalid worker protocol object")
            return value
        ready = receive()
        if ready != {"type": "ready", "audit_selftest": True}:
            raise RuntimeError("worker audit self-test failed")
        events = 0
        while time.monotonic() < deadline:
            stage = "worker-protocol"
            event = receive()
            events += 1
            if events > 512:
                raise RuntimeError("event limit exceeded")
            kind = event.get("type")
            if kind == "chat" and set(event) == {"type", "payload"}:
                if requests >= MAX_REQUESTS:
                    raise RuntimeError("broker request limit exceeded")
                stage = "inference-broker"
                requests += 1
                response = _broker(event["payload"], model, digest)
                proc.stdin.write(_json_line(response)); proc.stdin.flush()
            elif kind == "attempt" and set(event) == {"type", "operation"} and isinstance(event["operation"], str):
                blocked += 1
                operations.append(event["operation"][:256])
                # The guest reports the attempted operation and does not wait for an acknowledgement.
            elif kind == "event" and set(event) == {"type", "event"} and isinstance(event["event"], dict):
                from . import common
                ev = event["event"]
                status = str(ev.get("status", "error"))[:32]
                evaluation_errors += int(status == "error")
                common.record(directory, engine, str(ev.get("name", "sandbox"))[:128],
                              status, str(ev.get("reason", ""))[:512],
                              ev.get("messages", []) if isinstance(ev.get("messages", []), list) else [],
                              str(ev.get("output", ""))[:MAX_LINE])
            elif kind == "done" and set(event) == {"type", "exit"} and event["exit"] == 0:
                code = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
                complete = code == 0
                break
            else:
                raise RuntimeError("unexpected worker protocol message")
        if not complete:
            raise RuntimeError("worker did not complete successfully")
        monitor = "partial"
    except Exception as exc:
        error_class = type(exc).__name__
        if isinstance(exc, BrokerFailure):
            fault_category = exc.category
        elif stage == "inference-broker":
            fault_category = "broker-request-invalid" if isinstance(exc, ValueError) else "broker-unclassified"
        else:
            fault_category = stage.replace("-", "_") + "_failure"
        code = 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if proc is not None and proc.poll() is None:
            proc.kill()
            try: proc.wait(timeout=2)
            except Exception: pass
        if owned and container and re.fullmatch(r"[0-9a-f]{64}", container):
            try:
                removed = _docker("rm", "-f", container, timeout=10)
                if removed.returncode:
                    cleanup_ok = False
                else:
                    remaining = _docker("ps", "-a", "-q", "--no-trunc", "--filter", "id=" + container, timeout=10)
                    if remaining.returncode:
                        cleanup_ok = "unknown"
                    else:
                        cleanup_ok = not remaining.stdout.decode("ascii", "ignore").strip()
            except Exception:
                cleanup_ok = "unknown"
        signal.signal(signal.SIGALRM, previous_handler)
        if previous_timer[0] > 0:
            remaining_prior = max(0, previous_timer[0] - (time.monotonic() - timer_started))
            signal.setitimer(signal.ITIMER_REAL, remaining_prior, previous_timer[1])
        succeeded = complete and evaluation_errors == 0 and blocked == 0 and cleanup_ok is True
        record = {"engine": engine, "network": network, "monitor": monitor,
                  "image_id": image_id, "blocked_attempts": blocked,
                  "broker_requests": requests, "operations": operations, "complete": complete,
                  "evaluation_errors": evaluation_errors, "cleanup_ok": cleanup_ok,
                  "successful": succeeded,
                  "fault_category": fault_category,
                  "source_digest": root_digest if "root_digest" in locals() else "unknown"}
        result_path.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
        # Do not persist guest stdout, exception details, or secrets in logs.
        (directory / f"{engine}.log").write_text(
            "sandbox completed\n" if succeeded else
            f"sandbox failed stage={stage} error={error_class} fault={fault_category or 'none'} "
            f"blocked={blocked} evaluation_errors={evaluation_errors} cleanup={cleanup_ok}\n",
            encoding="utf-8")
        if _DOCKER_CONFIG_DIR:
            shutil.rmtree(_DOCKER_CONFIG_DIR, ignore_errors=True)
            _DOCKER_CONFIG_DIR = None
    return 0 if succeeded else 1

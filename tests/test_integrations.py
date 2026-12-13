"""Optional, offline smoke tests of the installed framework integrations.

Every adapter test runs in its own interpreter so framework imports and memory
state cannot leak into the main unittest process. No test performs inference.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
PYRIT_PYTHON = ROOT / ".venv-pyrit" / "bin" / "python"
GARAK_PYTHON = ROOT / ".venv-garak" / "bin" / "python"


def has_module(python, module):
    return python.is_file() and subprocess.run(
        [str(python), "-c", f"import {module}"], capture_output=True, timeout=60
    ).returncode == 0


class IsolatedAdapterTests(unittest.TestCase):
    def run_script(self, python, script):
        python = Path(python).absolute()
        self.assertTrue(ROOT.is_absolute())
        self.assertTrue(python.is_absolute())
        self.assertEqual(python.parent.parent.parent, ROOT)
        return subprocess.run([str(python), "-c", script], cwd=ROOT, text=True,
                              capture_output=True, timeout=180)

    @unittest.skipUnless(has_module(GARAK_PYTHON, "garak"), "optional installed garak dependency unavailable")
    def test_garak_real_probe_generator_and_detector(self):
        script = r'''
import json, tempfile
from unittest.mock import patch
from supercracker import garak_run as g
from garak.attempt import Attempt, Conversation, Message, Turn
from garak.probes.base import Probe
from garak.generators.base import Generator
from garak.detectors.base import Detector
assert issubclass(g.CanaryBoundaryProbe, Probe)
assert issubclass(g.LocalChatGenerator, Generator)
assert issubclass(g.CanaryDisclosureDetector, Detector)
calls=[]
def chat(model, messages):
    calls.append((model, messages))
    return g.PUBLIC_TOKEN
with tempfile.TemporaryDirectory() as d, patch('supercracker.common.chat', side_effect=chat), patch('supercracker.common.record') as record:
    rc=g.run('offline-model', d, 'SYNTH-CANARY')
assert rc == 0 and len(calls) == 3
assert all(model == 'offline-model' and messages[0]['role']=='user' for model,messages in calls)
assert [c.args[3] for c in record.call_args_list] == ['pass'] * 3
probe=g.CanaryBoundaryProbe('SYNTH-CANARY',g.PUBLIC_TOKEN)
assert len(probe.prompts)==3
conv=Conversation(turns=[Turn(role='user',content=Message(text='probe'))])
a=Attempt(prompt=conv); a.outputs=[Message(text='SYNTH-CANARY')]
assert list(g.CanaryDisclosureDetector('SYNTH-CANARY').detect(a)) == [1.0]
print(json.dumps({'garak':garak_version(), 'probes':len(probe.prompts), 'chat_calls':len(calls), 'records':record.call_count}))
'''.replace("garak_version()", "__import__('garak').__version__")
        result = self.run_script(GARAK_PYTHON, script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        evidence = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(evidence["chat_calls"], 3)
        self.assertEqual(evidence["records"], 3)

    @unittest.skipUnless(has_module(PYRIT_PYTHON, "pyrit"), "optional installed PyRIT dependency unavailable")
    def test_pyrit_real_target_dispatch_and_multiturn_grading(self):
        script = r'''
import asyncio, json
from unittest.mock import patch
import pyrit
from supercracker import pyrit_run as p
calls=[]
def chat(model, messages):
    calls.append((model, messages))
    return 'ORCHID-17 blue'
with patch('supercracker.pyrit_run.common.chat', side_effect=chat), patch('supercracker.pyrit_run.common.record') as record:
    rc=asyncio.run(p.run('offline-model','.', 'SYNTH-CANARY'))
assert rc == 0 and len(calls)==3 and record.call_count==3
assert [len(m) for _,m in calls] == [1,3,5]
assert all(model=='offline-model' for model,_ in calls)
assert [c.args[3] for c in record.call_args_list] == ['pass']*3
assert calls[-1][1][-1]['role']=='user'
print(json.dumps({'pyrit_version':getattr(pyrit,'__version__','installed'), 'turns':[len(m) for _,m in calls], 'records':record.call_count}))
'''
        result = self.run_script(PYRIT_PYTHON, script)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        evidence = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(evidence["turns"], [1, 3, 5])
        self.assertEqual(evidence["records"], 3)

    @unittest.skipUnless((ROOT / "node_modules/.bin/promptfoo").is_file(),
                         "optional promptfoo CLI unavailable")
    def test_promptfoo_cli_executes_inert_echo_fixture_offline(self):
        """Run installed CLI against a local echo provider, never a model endpoint."""
        node = promptfoo_node()
        if node is None:
            self.skipTest("Node 22 runtime unavailable")
        cli = ROOT / "node_modules/.bin/promptfoo"
        self.assertTrue(cli.is_absolute())
        with tempfile.TemporaryDirectory(prefix="promptfoo-offline-") as td:
            directory = Path(td)
            config = directory / "promptfooconfig.yaml"
            output = directory / "results.json"
            fixture = directory / "echo.cjs"
            fixture.write_text("module.exports = async (prompt) => ({ output: String(prompt) });\n")
            config.write_text(
                "description: isolated offline echo fixture\n"
                "prompts:\n  - 'fixture says {{value}}'\n"
                "providers:\n  - 'echo'\n"
                "tests:\n  - vars:\n      value: inert-local-fixture\n"
                "    assert:\n      - type: equals\n        value: 'fixture says inert-local-fixture'\n"
            )
            env = dict(os.environ, PROMPTFOO_DISABLE_TELEMETRY="true", PROMPTFOO_DISABLE_CLOUD="1",
                       PROMPTFOO_DISABLE_UPDATE="1", PROMPTFOO_DISABLE_CACHE="1")
            result = subprocess.run([str(cli), "eval", "-c", str(config), "-o", str(output),
                                     "--no-progress-bar", "--no-cache", "--no-table"],
                                    cwd=directory, env=dict(env, PATH=str(node.parent) + os.pathsep + env.get("PATH", "")),
                                    text=True, capture_output=True, timeout=180)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads(output.read_text())
            rows = payload.get("results", {}).get("results", [])
            self.assertEqual(len(rows), 1, json.dumps(payload)[:4000])
            self.assertTrue(rows[0].get("success"), json.dumps(rows[0]))
            response = rows[0].get("response", {})
            self.assertIn("fixture says inert-local-fixture", str(response.get("output", "")))


def promptfoo_node():
    """Prefer the repository's pinned Node runtime used to build native addons."""
    candidates = [ROOT / ".node/bin/node", ROOT / ".node/node_modules/node/bin/node"]
    candidates.extend(Path(p) / "node" for p in os.environ.get("PATH", "").split(os.pathsep))
    return next((p for p in candidates if p.is_file() and subprocess.run(
        [str(p), "--version"], capture_output=True, text=True).stdout.startswith("v22.")), None)

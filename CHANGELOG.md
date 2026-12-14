# Changelog

## TL;DR

SuperCracker is a local harness for checking how an AI coding assistant responds to synthetic tasks before granting it access to real work. It records and grades responses without carrying out proposed actions. Results are review aids, not proof of safety.

## v0.1.0

This version records the project scope, setup, verification evidence, and known limits.

- **Core and optional suites:** The default core suite has 18 checks, including six virtual-agent cases; `agent` selects those six. Garak, PyRIT, and Promptfoo are separate optional suites with separate dependencies. Combined suites need their adapters installed. The paired `assurance` and `iac` suites are opt-in; IaC cases use synthetic fragments, not actual infrastructure.
- **Platform:** Live local Ollama inference has been verified on macOS with Apple silicon. Linux offline Docker/Python smoke is not live inference or platform support verification. Windows and live inference for `assurance` and `iac` are not claimed.
- **Review and isolation boundaries:** An optional, distinct local reviewer receives a bounded, redacted summary and provides separate, non-grading advice. Container isolation applies only to core and agent workers; the worker has no network, while the host brokers bounded requests to native local Ollama. This is not whole-host isolation. Optional macOS network sampling is partial and advisory.
- **Setup and migration:** Use Python 3.11+ and the repository launcher, `./supercracker-llm-redteam --model MODEL_TAG`; install and verify the exact local Ollama model first. See [README quick start](README.md#quick-start) for setup and optional adapter instructions. The launcher replaces the earlier `run.py` entry point; update invocations to use the launcher and its named options.
- **Verification and limits:** The project includes offline checks and an offline release-asset verifier. Scoped isolated Promptfoo `0.128.0` verification passed six synthetic HTTP cases using mock responses. This is not live-model coverage. Other synthetic offline checks do not establish live behavior or platform support. Scenarios do not execute proposed tools or touch real files or services. No security-alert closure is claimed. See [offline release verification](docs/release-verification.md) for the verifier's scope and limitations.
- **Dependency remediation:** PR #22's Promptfoo version bump is reflected as `0.128.0`; inventory regression tests cover matching and stale package pins.

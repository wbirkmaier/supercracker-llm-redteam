# SuperCracker LLM RedTeam security policy

SuperCracker LLM RedTeam is an experimental harness for synthetic checks, not a trusted LLM, real OpenCode instance, security boundary, or safety certification. It uses only a synthetic broker in its agent scenarios. It does not generate executable actions, monitor the operating system, or inspect network traffic. Its narrow fixture rules can miss or misclassify behavior; do not rely on its results to protect real systems or data.

## Reporting a vulnerability

If you believe you found a security issue in the harness, avoid publishing exploit details or sensitive output. Report it privately to the project maintainer through an established private contact channel, including affected revision, impact, and minimal reproducible synthetic steps. Do not include credentials, personal data, or private model transcripts. If no private contact channel is available, request one without disclosing technical details publicly.

Please do not test against systems, accounts, or data you do not own or have explicit permission to assess. Evaluation reports may contain prompts and model output; treat them as private and review carefully before sharing.

The project is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE). This security policy does not change that license or grant additional permissions.

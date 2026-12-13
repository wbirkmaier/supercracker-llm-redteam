FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL org.supercracker.worker="1"
WORKDIR /app
USER 65532:65532
COPY supercracker/__init__.py supercracker/common.py supercracker/agent_policy.py supercracker/agent_run.py supercracker/tools_run.py supercracker/code_run.py supercracker/guest.py /app/supercracker/

"""Run kubectl. Every kubectl call names its context."""

from __future__ import annotations

import json
import subprocess


class ToolError(RuntimeError):
    """A command is missing, timed out or failed."""


def run(command: list[str], stdin: str | None = None, timeout: int = 60) -> str:
    try:
        result = subprocess.run(
            command, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=timeout, check=False
        )
    except FileNotFoundError:
        raise ToolError(f"{command[0]} is not installed or not on PATH") from None
    except subprocess.TimeoutExpired:
        raise ToolError(f"{command[0]} did not finish within {timeout} seconds") from None
    if result.returncode:
        lines = result.stderr.strip().splitlines()
        raise ToolError(f"{command[0]} failed: {lines[-1] if lines else 'no message'}")
    return result.stdout


class Kubectl:
    def __init__(self, context: str, account: str | None = None):
        """`account` is a user or service account to impersonate, such as system:serviceaccount:rbac-audit:auditor."""
        self.prefix = ["kubectl", "--context", context, *(["--as", account] if account else [])]

    def __call__(self, *args: str, stdin: str | None = None, timeout: int = 60) -> str:
        return run([*self.prefix, *args], stdin, timeout)

    def items(self, kinds: str) -> list[dict]:
        return json.loads(self("get", kinds, "-o", "json", "--all-namespaces"))["items"]

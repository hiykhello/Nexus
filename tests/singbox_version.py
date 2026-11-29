"""Verify an available sing-box binary without pinning a hardcoded revision."""
import os
import re
import subprocess


def require_singbox_version(binary="sing-box"):
    """Run `<binary> version`, enforce NEXUS_SINGBOX_REVISION if set, and return stdout."""
    result = subprocess.run(
        [str(binary), "version"],
        capture_output=True,
        text=True,
        check=True,
    )
    output = result.stdout
    expected = os.environ.get("NEXUS_SINGBOX_REVISION")
    if expected and f"Revision: {expected}" not in output:
        raise RuntimeError(f"unexpected sing-box revision (expected {expected})")
    return output


def require_singbox_revision(binary="sing-box"):
    """Verify `<binary> version` and return its reported Revision string."""
    output = require_singbox_version(binary)
    match = re.search(r"^Revision:\s*(\S+)", output, re.MULTILINE)
    return match.group(1) if match else "unknown"

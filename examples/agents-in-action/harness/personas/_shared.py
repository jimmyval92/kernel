"""Shared imports for harness personas.

Reaches into ../../fintech-refund-bot/ to reuse KernelClient + ToolResult +
KernelVerdict + AgentDeps without duplicating the verdict-normalizer logic.
The marquee is the canonical reference; harness personas are derivatives.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Add the marquee's directory to sys.path so we can import its modules.
_MARQUEE = Path(__file__).parent.parent.parent / "fintech-refund-bot"
if str(_MARQUEE) not in sys.path:
    sys.path.insert(0, str(_MARQUEE))

# noqa: E402 — imports below depend on the sys.path mutation above.
from kernel_client import KernelClient, KernelVerdict, ToolResult  # noqa: E402, F401
from tools import AgentDeps  # noqa: E402, F401
from agent import _resolve_model as resolve_model  # noqa: E402, F401

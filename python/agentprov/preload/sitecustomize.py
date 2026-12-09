"""Auto-install AgentProvenance Python T2 handoff hooks when configured via env.

Prepend `python/agentprov/preload` ahead of `python` on `PYTHONPATH` with
`AGENTPROV_T2_HANDOFF_PATH` set to automatically trace `ThreadPoolExecutor` and
`asyncio.run_in_executor` handoffs with zero changes to application code.
"""
import os

if os.environ.get("AGENTPROV_T2_HANDOFF_PATH"):
    from agentprov.t2_handoff import install_t2_hooks

    install_t2_hooks(os.environ["AGENTPROV_T2_HANDOFF_PATH"])

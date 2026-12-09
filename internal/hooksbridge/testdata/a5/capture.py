"""Run in a private Linux directory: venv/bin/python capture.py > capture.json."""

import asyncio
import json
import os
import platform
import socket
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def group(pid):
    path, = [s[3:] for s in Path(f"/proc/{pid}/cgroup").read_text().splitlines()
             if s.startswith("0::/")]
    return str((Path("/sys/fs/cgroup") / path.lstrip("/")).stat().st_ino)


def generation(pid):
    # stat field 22 is starttime; comm in parentheses may contain spaces.
    ticks = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return f"{boot}:{pid}:{ticks}"


def peer():
    # Both invocations have identical argv and send no application identity.
    if sys.stdin.buffer.read(1) != b"1":
        raise RuntimeError("executor closed gate")
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect("witness.sock")
        if s.recv(1) != b"1":
            raise RuntimeError("missing witness acknowledgement")


async def run_agent():
    from pydantic_ai import Agent, RunContext, models
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
    from pydantic_ai.models.function import FunctionModel

    models.ALLOW_MODEL_REQUESTS = False
    hooks, dispatch = [], []
    barrier = asyncio.Barrier(2)

    def model(messages, info):
        if any(isinstance(p, ToolReturnPart) for p in messages[-1].parts):
            return ModelResponse(parts=[TextPart("done")])
        return ModelResponse(parts=[ToolCallPart("probe", {}), ToolCallPart("probe", {})])

    agent = Agent(FunctionModel(model))

    @agent.tool
    async def probe(ctx: RunContext) -> str:
        base = {"tool_name": ctx.tool_name, "tool_use_id": ctx.tool_call_id}
        hooks.append(dict(base, hook_event_name="PreToolUse", timestamp=now(), tool_input={}))
        await barrier.wait()
        child = await asyncio.create_subprocess_exec(
            sys.executable, __file__, "peer", stdin=subprocess.PIPE
        )
        dispatch.append(dict(call=ctx.tool_call_id, pid=child.pid,
                             process=generation(child.pid), timestamp=now()))
        await child.communicate(b"1")
        if child.returncode != 0:
            raise RuntimeError(f"peer exited {child.returncode}")
        hooks.append(dict(base, hook_event_name="PostToolUse", timestamp=now()))
        return "ack"

    result = await asyncio.wait_for(agent.run("exercise two identical probe calls"), 20)
    parts = [p for m in result.all_messages() for p in m.parts]
    print(json.dumps(dict(
        framework=version("pydantic-ai-slim"), run=result.run_id, cgroup=group("self"),
        hooks=hooks, dispatch=dispatch,
        proposed=[p.tool_call_id for p in parts if isinstance(p, ToolCallPart)],
        returned=[p.tool_call_id for p in parts if isinstance(p, ToolReturnPart) and p.content == "ack"],
    )))


def capture():
    script = str(Path(__file__).resolve())
    with tempfile.TemporaryDirectory(dir=".") as work, socket.socket(socket.AF_UNIX) as listener:
        listener.bind(os.path.join(work, "witness.sock"))
        listener.listen(2)
        listener.settimeout(30)
        agent = subprocess.Popen([sys.executable, script, "agent"], cwd=work, stdout=subprocess.PIPE)
        peers, witnesses = [], []
        try:
            for _ in range(2):
                conn, _ = listener.accept()
                peers.append(conn)
                pid, _, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                witnesses.append(dict(timestamp=now(), pid=pid, process=generation(pid),
                                      cgroup=group(pid), dst="unix:witness.sock"))
            # Keep both processes alive until both independent observations exist.
            for conn in peers:
                conn.sendall(b"1")
            out, _ = agent.communicate(timeout=15)
            if agent.returncode:
                raise RuntimeError(f"agent exited {agent.returncode}")
        finally:
            for conn in peers:
                conn.close()
            if agent.poll() is None:
                agent.kill()
                agent.wait()
        print(json.dumps(dict(platform=platform.uname().machine, kernel=platform.release(),
                              python=platform.python_version(), harness=json.loads(out),
                              witnesses=witnesses), indent=2))


if __name__ == "__main__":
    if sys.argv[1:] == ["peer"]:
        peer()
    elif sys.argv[1:] == ["agent"]:
        asyncio.run(run_agent())
    else:
        capture()

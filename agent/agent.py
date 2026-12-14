"""A agent harness: an LLM solves tasks by running Python in AgentBox.

Needs: Ollama on this Mac (`ollama serve`, `ollama pull qwen3:0.6b`)
       and the server in the VM (`target/debug/agentbox-server`).
Run from the repo:   python3 agent/agent.py
point of this is to trigger a LLM workflow with predefined tasks and the models is calling a tool to create a sandbox
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk"))
from agentbox import Sandbox  # noqa: E402

OLLAMA = "http://127.0.0.1:11434/api/chat"
MODEL = os.environ.get("AGENT_MODEL", "qwen3:0.6b")
MAX_STEPS = 6  # LLM turns per task, so a confused model can't loop forever

SYSTEM = (
    "You solve tasks by writing Python 3 and running it with the run_python tool. "
    "Always run code to get the answer; never guess. Use print() to show results. "
    "Only the standard library is available, and there is no internet. "
    "When you have the answer, reply with just the final answer."
)

# The one tool the LLM gets. The LLM only writes text the harness runs it.
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "run_python",
            "description": "Run Python 3 code in a sandbox and return what it prints.",
            "parameters": {
                "type": "object",
                "properties": {"code": {"type": "string", "description": "Python code to run"}},
                "required": ["code"],
            },
        },
    }
]

# 5 tasks with known answers, so we can grade the agent.
TASKS = [
    ("What is the 50th prime number?", "229", None),
    ("What is the sum of the digits of 2**100?", "115", None),
    (
        "The file /tmp/sales.csv has columns item,price. What is the average price?",
        "14",
        "item,price\npen,12\ncup,7\nlamp,30\nbook,15\nsoap,6\n",
    ),
    ("How many vowels are in: the quick brown fox jumps over the lazy dog", "11", None),
    ("What is the 30th Fibonacci number, if the 1st and 2nd are both 1?", "832040", None),
]


def ask_llm(messages: list[dict]) -> dict:
    """Hand the chat so far to the model, remind it about run_python, and bring back its reply."""
    body = {"model": MODEL, "messages": messages, "tools": TOOLS, "stream": False, "think": False}
    req = urllib.request.Request(
        OLLAMA, data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read())["message"]


def solve(task: str, box: Sandbox) -> str:
    """Go back and forth with the model, running its code in the box, until it gives an answer or we give up."""
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": task}]
    for step in range(1, MAX_STEPS + 1):
        msg = ask_llm(messages)
        messages.append(msg)
        calls = msg.get("tool_calls") or []
        if not calls:
            return msg.get("content", "").strip()  # no tool call = final answer

        for call in calls:
            code = call["function"]["arguments"].get("code", "")
            print(f"   step {step}: run_python\n" + indent(code))
            r = box.run_python(code)  # ← the untrusted code runs HERE, in the box
            result = (r.stdout + r.stderr)[-2000:] or "(no output)"
            if r.timed_out:
                result += "\n[timed out]"
            print("   → " + result.strip().replace("\n", "\n     "))
            messages.append({"role": "tool", "tool_name": "run_python", "content": result})
    return "(gave up after %d steps)" % MAX_STEPS


def indent(text: str) -> str:
    """Tuck the model's code in under a little bar, so the log is easy to read."""
    return "\n".join("     | " + line for line in text.strip().splitlines())


def main() -> None:
    """Give the model each task in its own fresh box, check its answer, and keep score."""
    print(f"model: {MODEL}\n")
    passed = 0
    for i, (task, expected, data) in enumerate(TASKS, 1):
        print(f"[{i}] {task}")
        start = time.time()
        with Sandbox() as box:  # one fresh box per task, always destroyed
            if data:
                box.write_file("/tmp/sales.csv", data)
            answer = solve(task, box)
        ok = expected in answer
        passed += ok
        print(f"   answer: {answer!r}  {'ok' if ok else 'no want ' + expected}  ({time.time() - start:.1f}s)\n")
    print(f"solved {passed}/{len(TASKS)}")


if __name__ == "__main__":
    main()

"""Try the SDK. Start the server in the VM first: target/debug/agentbox-server
Run from the repo:  python3 sdk/example.py
"""

import sys

sys.path.insert(0, "sdk")  # so `import agentbox` finds sdk/agentbox/
from agentbox import Sandbox

with Sandbox() as box:
    print("box:", box.id)

    # 1. run Python
    r = box.run_python("print(sum(range(10)))")
    print("1) python:", r.stdout.strip(), "ok" if r.ok else "FAIL")

    # 2. files stay between steps
    box.write_file("/tmp/sales.csv", "item,price\na,10\nb,20\nc,30\n")
    r = box.run_python(
        "import csv\n"
        "rows = list(csv.DictReader(open('/tmp/sales.csv')))\n"
        "print(sum(int(r['price']) for r in rows) / len(rows))\n"
    )
    print("2) csv average:", r.stdout.strip())

    # 3. errors come back, they don't crash your program
    r = box.run_python("1/0")
    print("3) error:", r.stderr.strip().splitlines()[-1], "| exit", r.exit_code)

    # 4. time limit
    r = box.run("while :; do :; done", timeout=2)
    print("4) endless loop: timed_out =", r.timed_out)

    # 5. no network
    r = box.run_python("import urllib.request; urllib.request.urlopen('http://1.1.1.1', timeout=2)")
    print("5) network:", r.stderr.strip().splitlines()[-1])

    # 6. memory cap
    r = box.run_python("x = bytearray(300 * 1024 * 1024)")
    print("6) 300 MB: killed =", r.killed)

    saved_id = box.id

# leaving the `with` block destroyed the box
print("7) after with: box id =", box.id, "(was", saved_id + ")")

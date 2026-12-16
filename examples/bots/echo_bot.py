#!/usr/bin/env python3
"""Minimal MSNNext bot: echoes every message and answers nudges.

Usage:
    python3 echo_bot.py [path/to/msnnext] [--data DIR] [--name NAME]

It starts `msnnext bot`, prints an invite code and a contact link, accepts
every contact request and replies to each incoming text. Commands go to the
node as JSON lines on stdin, events come back as JSON lines on stdout.
"""

import json
import subprocess
import sys


def main() -> None:
    binary = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else "msnnext"
    extra = [arg for arg in sys.argv[1:] if arg != binary]
    if "--name" not in extra:
        extra += ["--name", "Echo"]
    node = subprocess.Popen(
        [binary, "bot", "--accept-contacts", *extra],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    def send(command: dict) -> None:
        node.stdin.write(json.dumps(command) + "\n")
        node.stdin.flush()

    for line in node.stdout:
        event = json.loads(line)
        kind = event["type"]
        if kind == "started":
            print(f"bot online as {event['displayName']} ({event['peerId']})", file=sys.stderr)
            send({"type": "requestContactLink"})
            send({"type": "createInvite"})
        elif kind == "contactLink":
            print(f"contact link: {event['link']}", file=sys.stderr)
        elif kind == "invite":
            print(f"invite code: {event['code']}", file=sys.stderr)
        elif kind == "message":
            message = event["message"]
            if message["direction"] == "in" and message["kind"] == "text":
                send({"type": "sendText", "peerId": message["peerId"], "text": f"echo: {message['body']}"})
            elif message["direction"] == "in" and message["kind"] == "nudge":
                send({"type": "sendNudge", "peerId": message["peerId"]})
        elif kind == "error":
            print(f"error: {event['message']}", file=sys.stderr)
        elif kind == "stopped":
            break


if __name__ == "__main__":
    main()

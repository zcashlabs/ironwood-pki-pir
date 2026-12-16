#!/usr/bin/env python3
"""Build a fresh loopback Ziggura network and run the live suite or an interactive stack.

    python3 -B scripts/ziggura-regtest.py --ziggura /path/to/ziggura [--serve]

The modern profile mines 255 blocks before activation. Each run uses disposable
databases. The supervisor owns all child processes, including across fork changes.
"""
import argparse
import contextlib
from functools import partial
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def respond(process, node):
    process.stdin.write(f"{node.port} {node.path}\n")
    process.stdin.flush()


def exercise(args, folder):
    sys.path.insert(0, str(args.ziggura))
    from tools.support.node import run, serve

    binary = args.ziggura / "zig-out/bin/ziggura"
    # Only the supervisor receives Ctrl-C. Each daemon gets one shutdown signal on exit.
    daemon = partial(serve, binary, network="modern", start_new_session=True)
    live = ROOT / "target/debug/ironwood-regtest"
    first, second = folder / "first", folder / "second"
    for db in (first, second):
        run(binary, "init", db, network="modern")
    with contextlib.ExitStack() as children:
        original = children.enter_context(contextlib.ExitStack())
        primary = original.enter_context(daemon(first))
        primary.call("generate", 255)
        mode = "serve" if args.serve else "suite"
        if args.serve:
            peer = children.enter_context(daemon(second, upstream=primary.peer))
            peer.wait_tip(primary.call("getbestblockhash"))
            for name, node in (("Primary", primary), ("Follower", peer)):
                print(f"{name} RPC http://127.0.0.1:{node.port}/  cookie {node.path}", flush=True)
            print("Ctrl-C stops the stack and removes the test databases.", flush=True)
        process = subprocess.Popen(
            [live, mode, str(primary.port), primary.path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True,
        )
        children.callback(stop, process)
        phases = []
        for line in process.stdout:
            marker = line.strip()
            if marker == "@PREFIX":
                # Sync the entire chain over P2P, then partition before either branch mines.
                with daemon(second, upstream=primary.peer) as peer:
                    peer.wait_tip(primary.call("getbestblockhash"))
                respond(process, primary)
            elif marker == "@WINNER":
                original.close()
                winner = children.enter_context(daemon(second))
                respond(process, winner)
            elif marker == "@REPLAY":
                recovered = children.enter_context(daemon(first, upstream=winner.peer))
                recovered.wait_tip(winner.call("getbestblockhash"))
                respond(process, recovered)
            else:
                print(marker, flush=True)
                continue
            phases.append(marker)
        if process.wait():
            raise SystemExit(f"live {mode} exited with {process.returncode}")
        if not args.serve and phases != ["@PREFIX", "@WINNER", "@REPLAY"]:
            raise SystemExit("fork exercise did not finish")
    if not args.serve:
        left, right = (run(binary, "fingerprint", db, network="modern") for db in (first, second))
        if left.splitlines()[0] != right.splitlines()[0]:
            raise SystemExit("Ziggura state mismatch on restart")
        print("PASS 7/7 flows and matching Ziggura state after restart", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ziggura", type=Path, required=True, help="NU9 Ziggura worktree")
    parser.add_argument("--serve", action="store_true", help="keep relay, publishers and RPC running")
    args = parser.parse_args()
    args.ziggura = args.ziggura.resolve(strict=True)
    os.environ["PATH"] = str(Path.home() / ".cargo/bin") + os.pathsep + os.environ["PATH"]
    subprocess.run(["tools/zig", "build", "-Doptimize=ReleaseSafe", "-j4"],
                   cwd=args.ziggura, check=True)
    subprocess.run(["cargo", "build", "--locked", "-p", "ironwood-regtest"], cwd=ROOT, check=True)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    with tempfile.TemporaryDirectory(prefix="ziggura-nu9-") as work:
        exercise(args, Path(work))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)

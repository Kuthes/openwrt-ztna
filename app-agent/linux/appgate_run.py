#!/usr/bin/env python3
"""Linux launcher (`appgate-run <cmd> [args...]`) that enrolls the exec'd child via SO_PEERCRED."""

from __future__ import annotations

import argparse
import os
import socket
import sys


def request_cgroup_enrollment(
    control_sock: str,
    child_pid: int | None = None,
    timeout: float = 3.0,
) -> tuple[bool, str]:
    """Connect to the root appgate-agent control socket and enroll child_pid (or self)."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(control_sock)
        if child_pid is not None:
            sock.sendall(f"ENROLL {int(child_pid)}\n".encode("ascii"))
        resp = sock.recv(256).decode("utf-8", "replace").strip()
        if resp.startswith("OK"):
            return True, resp
        return False, resp or "denied"
    except OSError as exc:
        return False, str(exc)
    finally:
        sock.close()


def spawn_and_enroll(cmd: list[str], control_sock: str) -> int:
    """Fork child, wait via CLOEXEC pipe until execvp replaces /proc/<pid>/exe, then enroll."""
    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, False)

    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            os.execvp(cmd[0], cmd)
        except OSError as exc:
            try:
                os.write(w_fd, f"{exc}\n".encode("utf-8", "replace"))
            finally:
                os.close(w_fd)
            os._exit(127)

    os.close(w_fd)
    err_chunks: list[bytes] = []
    try:
        while True:
            chunk = os.read(r_fd, 1024)
            if not chunk:
                break
            err_chunks.append(chunk)
    finally:
        os.close(r_fd)

    if err_chunks:
        msg = b"".join(err_chunks).decode("utf-8", "replace").strip()
        print(f"appgate-run: exec failed for {cmd[0]}: {msg}", file=sys.stderr)
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else 127

    ok, detail = request_cgroup_enrollment(control_sock, child_pid=pid)
    if not ok:
        print(f"appgate-run: enrollment warning ({detail})", file=sys.stderr)

    _, status = os.waitpid(pid, 0)
    if hasattr(os, "waitstatus_to_exitcode"):
        return os.waitstatus_to_exitcode(status)
    return (status >> 8) & 0xFF


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="appgate-run",
        description="Launch an allowlisted Linux application inside the AppGate cgroup v2 slice.",
    )
    parser.add_argument(
        "--control-sock",
        default="/run/appgate-agent/control.sock",
        help="Path to root appgate-agent SO_PEERCRED control socket",
    )
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command and arguments to exec")
    args = parser.parse_args(argv)

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("command required (e.g. appgate-run /usr/bin/teams-for-linux)")

    if not hasattr(os, "fork"):
        print("appgate-run requires POSIX fork()", file=sys.stderr)
        return 2

    return spawn_and_enroll(cmd, args.control_sock)


if __name__ == "__main__":
    raise SystemExit(main())

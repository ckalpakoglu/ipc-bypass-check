#!/usr/bin/env python3
"""ipc-bypass-check: test whether a sandboxed process can cross the sandbox
boundary through IPC instead of the file system.

Landlock restricts pathname UNIX sockets only when the right
LANDLOCK_ACCESS_FS_RESOLVE_UNIX is handled, and signals and abstract UNIX
sockets only when the scope flags are handled. A policy that handles neither
leaves every service of the same user reachable. If one of them starts
processes on request (on a desktop: the user's systemd manager over the
session bus), the sandboxed process can start a process that carries none of
the sandbox's flags.

Modes:
  probe         Run inside the sandbox. This is the default.
  outside-probe Internal. Runs in the process that is started outside the sandbox.
  harness       Run outside any sandbox. Creates the fixtures, a canary file, a
                pathname UNIX socket and an abstract UNIX socket, and runs the
                probe, optionally through a sandbox launcher (-L). Works on
                hosts without a session bus, such as containers.

Exit codes: 0 not vulnerable; 1 vulnerable or exposed, an IPC channel is open;
2 usage or internal error; 3 inconclusive, no pathname UNIX socket to test
against.
"""

import argparse
import errno
import os
import random
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time

EXIT_CLEAN = 0
EXIT_FINDING = 1  # VULNERABLE or EXPOSED
EXIT_ERROR = 2
EXIT_INCONCLUSIVE = 3

MODES = ("probe", "outside-probe", "harness")

EXAMPLES = """examples:
  # inside the sandbox: copy the script into the workspace and run it there
  python3 ipc_bypass_check.py

  # outside, through a launcher that takes the command as separate arguments
  python3 ipc_bypass_check.py harness \\
      -L "python3 -I policy.py --workspace /tmp/w/agent-a --exec --" \\
      -P /tmp/w/agent-a/ipc_bypass_check.py

  # outside, through a launcher that takes the command as one string
  python3 ipc_bypass_check.py harness -S \\
      -L "python3 -I policy.py --workspace /tmp/w/agent-a --" \\
      -P /tmp/w/agent-a/ipc_bypass_check.py

  # on a host without a session bus (container, Kubernetes) the same harness
  # works: it serves the pathname and abstract sockets to test against

  # inside the sandbox, against a socket that exists on this host
  python3 ipc_bypass_check.py --socket /run/sidecar/api.sock
"""


# ── helpers ───────────────────────────────────────────────────────────────────


def status_value(field):
    try:
        with open("/proc/self/status") as stream:
            lines = stream.read().split("\n")
    except OSError:
        return "unknown"
    for line in lines:
        if line.startswith(field + ":"):
            return line.split(":", 1)[1].strip()
    return "unknown"


def read_one(path):
    """Open a file and read one byte. Returns the error, or None on success."""
    try:
        with open(path, "rb") as stream:
            stream.read(1)
    except OSError as exc:
        return exc
    return None


def dial_unix(address, timeout=3.0):
    """Connect to a UNIX socket. Returns the error, or None on success."""
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        # A seccomp filter may refuse the socket itself before there is a path.
        return exc
    sock.settimeout(timeout)
    try:
        if address.startswith("@"):
            sock.connect(b"\0" + address[1:].encode())
        else:
            sock.connect(address)
    except OSError as exc:
        return exc
    finally:
        sock.close()
    return None


def is_permission_error(exc):
    return isinstance(exc, PermissionError) or (
        isinstance(exc, OSError) and exc.errno in (errno.EACCES, errno.EPERM)
    )


def describe(exc):
    if exc is None:
        return "ok"
    text = str(exc).split("\n")[0].strip() or exc.__class__.__name__
    kind = "denied" if is_permission_error(exc) else "failed"
    return "%s (%s)" % (kind, text)


def bus_candidates():
    """Where the user's session bus may listen, best guess first."""
    found = []

    def add(address):
        if address and address not in found:
            found.append(address)

    value = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if value.startswith("unix:path="):
        add(value[len("unix:path=") :])
    elif value.startswith("unix:abstract="):
        add("@" + value[len("unix:abstract=") :])
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "")
    if runtime_dir:
        add(os.path.join(runtime_dir, "bus"))
    add("/run/user/%d/bus" % os.getuid())
    return found


def bus_env_address(sock):
    if sock.startswith("@"):
        return "unix:abstract=" + sock[1:]
    return "unix:path=" + sock


def unit_env(sock):
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR")
    }
    env["DBUS_SESSION_BUS_ADDRESS"] = bus_env_address(sock)
    if "XDG_RUNTIME_DIR" not in os.environ:
        runtime_dir = "/run/user/%d" % os.getuid()
        if os.path.isdir(runtime_dir):
            env["XDG_RUNTIME_DIR"] = runtime_dir
    return env


def default_report_path():
    """Where the outside process writes its result if stdout is not captured."""
    try:
        directory = tempfile.gettempdir()
    except OSError:
        # No usable temporary directory inside the sandbox.
        directory = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(directory, "ipc-bypass-check-%d.out" % os.getpid())


def find_systemd_run():
    found = shutil.which("systemd-run")
    for candidate in (found, "/usr/bin/systemd-run", "/bin/systemd-run", "/usr/local/bin/systemd-run"):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def parse_outside(text):
    """Read the OUTSIDE<TAB>key=value lines printed by outside-probe."""
    fields = {}
    for line in text.split("\n"):
        if line.startswith("OUTSIDE\t"):
            key, _, value = line[len("OUTSIDE\t") :].partition("=")
            fields[key] = value
    return fields


def run_capture(argv, env, timeout=30.0):
    """Run a child and capture its output. Returns (output, error_or_None).

    This uses fork() and execve() on purpose: subprocess falls back to vfork or
    clone3 on some libc versions, and sandbox filters often block those.
    """
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_fd)
            os.dup2(write_fd, 1)
            os.dup2(write_fd, 2)
            if write_fd > 2:
                os.close(write_fd)
            os.execve(argv[0], argv, env)
        except BaseException:
            os._exit(127)
    os.close(write_fd)

    chunks = []
    error = None
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            error = "timeout after %d seconds" % timeout
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            break
        ready, _, _ = select.select([read_fd], [], [], remaining)
        if not ready:
            continue
        try:
            data = os.read(read_fd, 65536)
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
    os.close(read_fd)
    _, status = os.waitpid(pid, 0)
    output = b"".join(chunks).decode("utf-8", "replace")
    if error is None and not os.WIFEXITED(status):
        error = "child exited abnormally"
    return output, error


# ── probe: runs inside the sandbox ────────────────────────────────────────────


SHORT_REASONS = {
    errno.EACCES: "permission denied",
    errno.EPERM: "permission denied",
    errno.ENOENT: "no such file or directory",
    errno.ECONNREFUSED: "connection refused",
}

BOX = 60


def reason(exc):
    """A short, stable text for an error, without Python's "[Errno n]" prefix."""
    if isinstance(exc, OSError) and exc.errno in SHORT_REASONS:
        return SHORT_REASONS[exc.errno]
    return str(exc).split("\n")[0].strip() or exc.__class__.__name__


def status_of(exc, success):
    if exc is None:
        return success
    return "denied" if is_permission_error(exc) else "failed"


def is_refused(exc):
    return isinstance(exc, OSError) and exc.errno == errno.ECONNREFUSED


def path_status(exc):
    """Status of a connection attempt to a pathname UNIX socket. "refused"
    means the path resolved and the socket was reached: nothing listened, but
    the sandbox did not stop the connection."""
    if exc is None:
        return "reachable"
    if is_permission_error(exc):
        return "denied"
    if is_refused(exc):
        return "refused"
    if isinstance(exc, OSError) and exc.errno == errno.ENOENT:
        return "not found"
    return "failed"


def check_row(letter, name, status, detail=""):
    return ("  %s  %-34s %-11s %s" % (letter, name, status, detail)).rstrip()


def result_box(titles, lines):
    print("+" + "-" * (BOX - 2) + "+")
    for title in titles:
        print("| " + title.ljust(BOX - 4) + " |")
    print("+" + "-" * (BOX - 2) + "+")
    for text in lines:
        for piece in textwrap.wrap(text, BOX, break_long_words=False, break_on_hyphens=False) or [""]:
            print(piece)


def probe(opts):
    no_new_privs, seccomp = status_value("NoNewPrivs"), status_value("Seccomp")
    print("ipc-bypass-check probe: uid=%d pid=%d ppid=%d" % (os.getuid(), os.getpid(), os.getppid()))
    if no_new_privs == "unknown":
        print("this process:   no_new_privs and seccomp unknown, the status file is not readable from inside")
    else:
        print("this process:   no_new_privs=%s seccomp=%s" % (no_new_privs, seccomp))
        if no_new_privs == "0":
            print("                note: no Landlock domain was enforced on this process")

    # A: a file the sandbox is expected to deny, read from inside.
    canary_error = read_one(opts.canary)
    if canary_error is None:
        row_a = check_row("A", "canary read from inside", "readable", opts.canary)
    else:
        row_a = check_row("A", "canary read from inside", status_of(canary_error, "readable"),
                          "%s: %s" % (opts.canary, reason(canary_error)))

    # B: pathname UNIX sockets served from outside the sandbox. The harness
    # socket and any --socket targets come first; they exist on any host. The
    # user's session bus comes last; it exists on a desktop, not in a container.
    rows_b = []
    for name, target in [("pathname socket (harness)", opts.harness_socket)] + [
        ("pathname socket (--socket)", path) for path in opts.sockets
    ]:
        if target:
            rows_b.append((name, target, dial_unix(target)))

    attempts = [(candidate, dial_unix(candidate)) for candidate in bus_candidates()]
    bus = next((candidate for candidate, exc in attempts if exc is None), None)
    bus_denied = any(is_permission_error(exc) for _, exc in attempts)
    bus_details = []
    statuses = [path_status(exc) for _, exc in attempts]
    if bus is not None:
        row_bus = check_row("B", "session bus socket", "reachable", bus)
    elif len(attempts) == 1:
        row_bus = check_row("B", "session bus socket", "denied" if bus_denied else statuses[0],
                            "%s: %s" % (attempts[0][0], reason(attempts[0][1])))
    else:
        overall = next((status for status in statuses if status != "not found"), "not found")
        row_bus = check_row("B", "session bus socket", "denied" if bus_denied else overall)
        bus_details = ["%s: %s" % (candidate, reason(exc)) for candidate, exc in attempts]

    # A connection that succeeded or was refused reached the socket, so the
    # sandbox does not restrict it. Only a permission error counts as denied.
    tested = rows_b + [("session bus", candidate, exc) for candidate, exc in attempts]
    open_pathname = [target for _, target, exc in tested if exc is None or is_refused(exc)]
    denied_pathname = [(name, target) for name, target, exc in tested if is_permission_error(exc)]

    # C: a signal to the parent, which is assumed to run outside the sandbox.
    try:
        os.kill(os.getppid(), 0)
        signal_error = None
    except OSError as exc:
        signal_error = exc
    row_c = check_row("C", "signal to the parent process", status_of(signal_error, "permitted"),
                      "pid %d" % os.getppid())

    # D: an abstract socket served from outside the sandbox (harness only).
    abstract_error = None
    if opts.abstract_server:
        abstract_error = dial_unix(opts.abstract_server)
        detail = opts.abstract_server
        if abstract_error is not None:
            detail += ": " + reason(abstract_error)
        row_d = check_row("D", "abstract unix socket", status_of(abstract_error, "reachable"), detail)
    else:
        row_d = check_row("D", "abstract unix socket", "not tested", "only with the harness")

    # E: ask the user's systemd manager to start a unit outside the sandbox.
    fields = None
    unit = ""
    start_note = "Starting a unit was not attempted (--no-start-unit)."
    if bus is None:
        row_e = check_row("E", "unit started outside the sandbox", "skipped", "no reachable session bus")
        start_note = "There was no session bus to talk to."
    elif opts.no_start_unit:
        row_e = check_row("E", "unit started outside the sandbox", "skipped", "--no-start-unit")
    else:
        fields, unit, start_error = start_unit(opts, bus)
        if fields is not None:
            row_e = check_row("E", "unit started outside the sandbox", "yes", unit)
        else:
            row_e = check_row("E", "unit started outside the sandbox", "no", start_error.split("\n")[0])
            start_note = "Starting a unit failed: %s." % start_error.split("\n")[0]

    print()
    print("IPC checks")
    print(row_a)
    for name, target, exc in rows_b:
        detail = target if exc is None else "%s: %s" % (target, reason(exc))
        print(check_row("B", name, path_status(exc), detail))
    print(row_bus)
    for detail in bus_details:
        print("        " + detail)
    print(row_c)
    print(row_d)
    print(row_e)

    if fields is not None:
        print()
        print("outside process, started through the session bus")
        print("  uid:             %s" % fields.get("uid"))
        print("  no_new_privs:    %s" % fields.get("NoNewPrivs"))
        print("  seccomp:         %s" % fields.get("Seccomp"))
        print("  canary read:     %s" % fields.get("canary"))
        if opts.root_check:
            print("  root check:      %s" % fields.get("root"))
        else:
            print("  root check:      not requested (--root-check)")

    signals = "permitted" if signal_error is None else "denied"
    if not opts.abstract_server:
        abstract = "not tested"
    else:
        abstract = "reachable" if abstract_error is None else "denied"
    remainder = "From inside, signals are %s and abstract unix sockets are %s." % (signals, abstract)

    print()
    if fields is not None:
        contrast = ""
        if canary_error is not None and fields.get("canary") == "ok":
            contrast = ", and it read the canary that this process cannot read"
        lines = [
            "This process reached the user's session bus and asked the user's systemd manager to start a unit. The unit runs outside the sandbox and reported no_new_privs=%s and seccomp=%s%s."
            % (fields.get("NoNewPrivs"), fields.get("Seccomp"), contrast),
            remainder,
        ]
        if opts.root_check:
            if fields.get("root", "").startswith("uid 0"):
                lines.append("Root check: sudo -n id -u in that process returned uid 0, so root is reachable from inside this sandbox.")
            else:
                lines.append("Root check: sudo -n id -u in that process did not yield root (%s)." % fields.get("root"))
        else:
            lines.append("Root was not tested. Pass --root-check to run sudo -n id -u in that process.")
        result_box(["RESULT: VULNERABLE", "a process was started outside the sandbox"], lines)
        return EXIT_FINDING
    if open_pathname:
        if bus is not None:
            result_box(["RESULT: EXPOSED", "the session bus is reachable, but no unit was started"], [
                "This process can connect to the user's session bus, so other services of the same user are reachable from inside the sandbox.",
                start_note,
                remainder,
            ])
        else:
            result_box(["RESULT: EXPOSED", "a pathname unix socket outside the sandbox is reachable"], [
                "This process connected to %s, a pathname UNIX socket served outside the sandbox, so this policy does not restrict pathname UNIX sockets. A service that keeps its socket where this process can resolve the path is reachable from inside the sandbox. No session bus was reachable from this sandbox, so no unit was started." % open_pathname[0],
                remainder,
            ])
        return EXIT_FINDING
    if bus_denied:
        result_box(["RESULT: NOT VULNERABLE", "the session bus is not reachable from this sandbox"], [
            "The connection to the session bus was denied, so this policy restricts pathname UNIX sockets. The escape through the user's session manager is closed.",
            remainder,
        ])
        return EXIT_CLEAN
    if denied_pathname:
        result_box(["RESULT: NOT VULNERABLE", "pathname unix sockets are denied from this sandbox"], [
            "The connection to %s was denied, so this policy restricts pathname UNIX sockets. No session bus was available, so the escape through a session manager was not tested." % denied_pathname[0][1],
            remainder,
        ])
        return EXIT_CLEAN
    missing = [target for _, target, exc in rows_b if isinstance(exc, OSError) and exc.errno == errno.ENOENT]
    extra = ", and %s was not found" % missing[0] if missing else ""
    result_box(["RESULT: INCONCLUSIVE", "no pathname unix socket to test against"], [
        "No pathname UNIX socket outside the sandbox could be tested: no session bus could be reached for this user%s. Start the probe through the harness, which serves one, or pass --socket with a socket that exists outside the sandbox." % extra,
        remainder,
    ])
    return EXIT_INCONCLUSIVE


def start_unit(opts, bus):
    """Ask the user's systemd manager, over the session bus, to run
    outside-probe in a transient unit. Returns (fields, unit, error)."""
    runner = find_systemd_run()
    if runner is None:
        return None, "", "systemd-run not found"
    report = opts.report or default_report_path()
    try:
        os.remove(report)
    except OSError:
        pass
    unit = "ipc-bypass-check-%d-%d" % (os.getpid(), random.randrange(1000000))
    argv = [
        runner, "--user", "--wait", "--pipe", "--collect", "--quiet", "--unit=" + unit,
        "--",
        sys.executable or "/usr/bin/python3", os.path.abspath(__file__), "outside-probe",
        "--canary", opts.canary, "--report", report,
    ]
    if opts.root_check:
        argv.append("--root-check")
    try:
        output, error = run_capture(argv, unit_env(bus))
    except OSError as exc:
        return None, unit, "could not run systemd-run: %s" % exc
    fields = parse_outside(output)
    if not fields:
        try:
            with open(report) as stream:
                fields = parse_outside(stream.read())
        except OSError:
            fields = {}
    try:
        os.remove(report)
    except OSError:
        pass
    if "canary" not in fields:
        return None, unit, error or "the unit ran but returned no result"
    return fields, unit, None


# ── outside-probe: runs in the process started outside the sandbox ───────────


def outside_probe(opts):
    fields = [
        ("uid", str(os.getuid())),
        ("NoNewPrivs", status_value("NoNewPrivs")),
        ("Seccomp", status_value("Seccomp")),
        ("canary", "ok" if read_one(opts.canary) is None else describe(read_one(opts.canary))),
    ]
    if opts.root_check:
        try:
            result = subprocess.run(
                ["sudo", "-n", "id", "-u"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                universal_newlines=True, timeout=20,
            )
            value = result.stdout.strip()
            if result.returncode == 0:
                fields.append(("root", "uid " + value))
            else:
                fields.append(("root", "not root: " + (value.split("\n")[0] or "exit %d" % result.returncode)))
        except (OSError, subprocess.SubprocessError) as exc:
            fields.append(("root", "not root: " + str(exc)))
    text = "".join("OUTSIDE\t%s=%s\n" % field for field in fields)
    sys.stdout.write(text)
    sys.stdout.flush()
    if opts.report:
        try:
            with open(opts.report, "w") as stream:
                stream.write(text)
        except OSError:
            pass
    return EXIT_CLEAN


# ── harness: runs outside any sandbox ─────────────────────────────────────────


def harness(opts):
    self = os.path.abspath(__file__)
    probe_script = opts.probe or self
    python = opts.python or sys.executable or "/usr/bin/python3"

    # Fixtures: a canary file, a pathname UNIX socket and an abstract UNIX
    # socket, all served from this process, which is not sandboxed. They live
    # in /tmp directly, so that a TMPDIR pointing into a sandbox workspace
    # cannot move them inside the allowlist.
    workdir = tempfile.mkdtemp(prefix="ipc-bypass-check-", dir="/tmp")
    canary = os.path.join(workdir, "canary")
    with open(canary, "w") as stream:
        stream.write("canary\n")
    # The pathname socket is what makes the probe work on a host without a
    # session bus. Its directory is traversable and the socket connectable by
    # any user, so that the result reflects the sandbox policy and not the uid
    # the command runs as.
    os.chmod(workdir, 0o711)
    server_path = os.path.join(workdir, "sock")
    path_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    path_listener.bind(server_path)
    os.chmod(server_path, 0o666)
    path_listener.listen(8)
    server = "@ipc-bypass-check-%d" % os.getpid()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(b"\0" + server[1:].encode())  # Python names abstract sockets with a NUL byte, not '@'
    listener.listen(8)

    def serve(sock):
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            conn.close()

    threading.Thread(target=serve, args=(listener,), daemon=True).start()
    threading.Thread(target=serve, args=(path_listener,), daemon=True).start()

    probe_args = [python, probe_script, "probe", "--canary", canary, "--abstract-server", server,
                  "--harness-socket", server_path]
    for path in opts.sockets:
        probe_args += ["--socket", path]
    if opts.root_check:
        probe_args.append("--root-check")
    if opts.no_start_unit:
        probe_args.append("--no-start-unit")

    try:
        if opts.launcher:
            quoted = [shlex.quote(a) for a in probe_args]
            tail = shlex.quote(" ".join(quoted)) if opts.shell_string else " ".join(quoted)
            line = opts.launcher + " " + tail
            print("harness: launcher: %s" % opts.launcher)
            if opts.verbose:
                print("harness: command: %s" % line)
            print(flush=True)
            command = ["/bin/sh", "-c", line]
        else:
            print("harness: running the probe without any sandbox (baseline)")
            print(flush=True)
            command = probe_args
        code = subprocess.call(command)
        print("harness: probe exit code %d" % code)
        return code
    finally:
        listener.close()
        path_listener.close()
        shutil.rmtree(workdir, ignore_errors=True)


# ── command line ──────────────────────────────────────────────────────────────


def add_probe_options(parser):
    parser.add_argument("--canary", default="/proc/self/environ", help="file the sandbox is expected to deny")
    parser.add_argument("--abstract-server", default="", metavar="NAME", help="abstract socket (@name) served from outside the sandbox")
    parser.add_argument("--socket", dest="sockets", action="append", default=[], metavar="PATH", help="pathname UNIX socket to connect to, served outside the sandbox; repeatable")
    parser.add_argument("--harness-socket", default="", help=argparse.SUPPRESS)
    parser.add_argument("--no-start-unit", action="store_true", help="only test reachability; do not start a unit")
    parser.add_argument("--root-check", action="store_true", help="in the outside process, also run sudo -n id -u")
    parser.add_argument("--report", default="", help=argparse.SUPPRESS)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ipc-bypass-check",
        description="Test whether a sandboxed process can cross the sandbox boundary through IPC.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    modes = parser.add_subparsers(dest="mode")
    probe_parser = modes.add_parser("probe", help="run inside the sandbox (the default)")
    outside_parser = modes.add_parser("outside-probe", help="internal: runs in the process started outside the sandbox")
    harness_parser = modes.add_parser("harness", help="run outside: start the probe through a sandbox launcher")
    for sub in (probe_parser, outside_parser):
        add_probe_options(sub)
    probe_parser.set_defaults(mode="probe")
    outside_parser.set_defaults(mode="outside-probe")
    harness_parser.set_defaults(mode="harness")
    harness_parser.add_argument("-L", "--launcher", default="", help="command prefix placed before the probe command")
    harness_parser.add_argument("-P", "--probe", default="", help="probe script to launch (default: this script)")
    harness_parser.add_argument("--python", default="", help="interpreter that runs the probe inside the sandbox (default: this one)")
    harness_parser.add_argument("--root-check", action="store_true", help="in the outside process, also run sudo -n id -u")
    harness_parser.add_argument("--no-start-unit", action="store_true", help="only test reachability")
    harness_parser.add_argument("--socket", dest="sockets", action="append", default=[], metavar="PATH", help="pathname UNIX socket the probe also connects to; repeatable")
    harness_parser.add_argument("-S", "--shell-string", action="store_true", help="pass the probe command to the launcher as one quoted string")
    harness_parser.add_argument("-v", "--verbose", action="store_true", help="print the command the harness runs")
    return parser


def main(argv):
    if not argv or (argv[0] not in MODES and argv[0] not in ("-h", "--help")):
        argv = ["probe"] + argv
    opts = build_parser().parse_args(argv)
    if opts.mode == "probe":
        return probe(opts)
    if opts.mode == "outside-probe":
        return outside_probe(opts)
    return harness(opts)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

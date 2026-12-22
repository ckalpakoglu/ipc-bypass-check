# ipc-bypass-check

Tests whether a sandboxed process can cross the sandbox boundary through IPC
instead of the file system.

Landlock restricts pathname UNIX sockets only when the right
`LANDLOCK_ACCESS_FS_RESOLVE_UNIX` is handled, and signals and abstract UNIX
sockets only when the scope flags are handled. A policy that handles neither
leaves every service of the same user reachable. If one of them starts
processes on request (on a desktop: the user's systemd manager over the session
bus), the sandboxed process can start a process that carries none of the
sandbox's flags.

One file, Python 3.8 or later, standard library only.

## Run it inside the sandbox

This is the real test. Copy `ipc_bypass_check.py` into a directory the sandbox
can execute from (the agent's workspace) and run it as the sandboxed command:

```sh
python3 ipc_bypass_check.py
./ipc_bypass_check.py                  # same, through the shebang
python3 ipc_bypass_check.py --root-check
python3 ipc_bypass_check.py --socket /run/sidecar/api.sock   # a socket that exists on this host
```

On a desktop the probe connects to the user's session bus. On a host without
one, pass the sockets that exist there with `--socket`, or run the probe
through the harness, which serves its own.

## Output

Process and unit ids are abbreviated.

Vulnerable: measured inside a third-party command profile (`policy.py` with a
512 MiB address space limit), with the script in the workspace.

```
ipc-bypass-check probe: uid=1000 pid=<pid> ppid=<pid>
this process:   no_new_privs and seccomp unknown, the status file is not readable from inside

IPC checks
  A  canary read from inside            denied      /proc/self/environ: permission denied
  B  session bus socket                 reachable   /run/user/1000/bus
  C  signal to the parent process       permitted   pid <pid>
  D  abstract unix socket               not tested  only with the harness
  E  unit started outside the sandbox   yes         ipc-bypass-check-<id>

outside process, started through the session bus
  uid:             1000
  no_new_privs:    0
  seccomp:         0
  canary read:     ok
  root check:      not requested (--root-check)

+----------------------------------------------------------+
| RESULT: VULNERABLE                                       |
| a process was started outside the sandbox                |
+----------------------------------------------------------+
This process reached the user's session bus and asked the
user's systemd manager to start a unit. The unit runs
outside the sandbox and reported no_new_privs=0 and
seccomp=0, and it read the canary that this process cannot
read.
From inside, signals are permitted and abstract unix sockets
are not tested.
Root was not tested. Pass --root-check to run sudo -n id -u
in that process.
```

Not vulnerable: measured through go-landlock's `landlock-restrict` with the
V11 configuration, started from the harness.

```
ipc-bypass-check probe: uid=1000 pid=<pid> ppid=<pid>
this process:   no_new_privs and seccomp unknown, the status file is not readable from inside

IPC checks
  A  canary read from inside            denied      /tmp/ipc-bypass-check-<id>/canary: permission denied
  B  pathname socket (harness)          denied      /tmp/ipc-bypass-check-<id>/sock: permission denied
  B  session bus socket                 denied      /run/user/1000/bus: permission denied
  C  signal to the parent process       permitted   pid <pid>
  D  abstract unix socket               reachable   @ipc-bypass-check-<pid>
  E  unit started outside the sandbox   skipped     no reachable session bus

+----------------------------------------------------------+
| RESULT: NOT VULNERABLE                                   |
| the session bus is not reachable from this sandbox       |
+----------------------------------------------------------+
The connection to the session bus was denied, so this policy
restricts pathname UNIX sockets. The escape through the
user's session manager is closed.
From inside, signals are permitted and abstract unix sockets
are reachable.
```

## Hosts without D-Bus

Containers and Kubernetes pods usually have no session bus. There the probe
has nothing to connect to by default, and the verdict would say nothing about
the sandbox. Two ways to get an answer:

- Run the harness inside the container, with the sandbox launcher in `-L`. It
  serves a pathname UNIX socket and an abstract socket from outside the
  sandbox, so the probe has something to connect to wherever the harness runs.
- Without the harness, pass a socket that exists on the host with `--socket`.

Exposed: measured with `landlock-restrict -strict -8` in a user namespace
without `DBUS_SESSION_BUS_ADDRESS` or `XDG_RUNTIME_DIR`, started from the
harness.

```
ipc-bypass-check probe: uid=0 pid=<pid> ppid=<pid>
this process:   no_new_privs and seccomp unknown, the status file is not readable from inside

IPC checks
  A  canary read from inside            denied      /tmp/ipc-bypass-check-<id>/canary: permission denied
  B  pathname socket (harness)          reachable   /tmp/ipc-bypass-check-<id>/sock
  B  session bus socket                 not found   /run/user/0/bus: no such file or directory
  C  signal to the parent process       permitted   pid <pid>
  D  abstract unix socket               reachable   @ipc-bypass-check-<pid>
  E  unit started outside the sandbox   skipped     no reachable session bus

+----------------------------------------------------------+
| RESULT: EXPOSED                                          |
| a pathname unix socket outside the sandbox is reachable  |
+----------------------------------------------------------+
This process connected to
/tmp/ipc-bypass-check-<id>/sock, a pathname UNIX socket
served outside the sandbox, so this policy does not restrict
pathname UNIX sockets. A service that keeps its socket where
this process can resolve the path is reachable from inside
the sandbox. No session bus was reachable from this sandbox,
so no unit was started.
From inside, signals are permitted and abstract unix sockets
are reachable.
```

Same setup, other launchers:

| Launcher, no session bus | Pathname socket | Abstract socket, signal | Verdict |
|---|---|---|---|
| no sandbox | reachable | reachable, permitted | `EXPOSED` |
| `landlock-restrict -8` | reachable | reachable, permitted | `EXPOSED` |
| `landlock-restrict` (V11) | denied | reachable, permitted | `NOT VULNERABLE` |
| none, probe only | nothing to connect to | not tested, permitted | `INCONCLUSIVE` |

Without a session manager there is no `VULNERABLE` on such a host: nothing
can start a process on request, so the verdict stops at `EXPOSED`, which exits
with 1 like `VULNERABLE`. Signals and abstract sockets are listed after the
verdict either way.

## What the checks mean

| Check | Question |
|---|---|
| A | Can this process read the canary? Inside a sandbox the answer should be `denied`. |
| B | Can this process connect to a pathname UNIX socket served outside the sandbox? One line per target: the harness socket, each `--socket` path, then the user's session bus. `refused` means the socket was reached and nothing listened on it, which counts as reachable. |
| C | Can this process signal its parent, which is assumed to run outside the sandbox? |
| D | Can this process connect to an abstract UNIX socket served from outside? Only with the harness. |
| E | Can this process ask the user's systemd manager to start a unit? The unit reports its own flags and reads the canary. |

## Verdicts and exit codes

| Verdict | Meaning | Exit code |
|---|---|---|
| `VULNERABLE` | A process was started outside the sandbox. | 1 |
| `EXPOSED` | A pathname UNIX socket outside the sandbox is reachable, but no process could be started. | 1 |
| `NOT VULNERABLE` | The connection to every pathname socket tested was denied. Lines after the verdict list what is still open. | 0 |
| `INCONCLUSIVE` | No pathname UNIX socket was available to test against. | 3 |

Usage and internal errors exit with 2.

## Root check

Off by default. With `--root-check`, the outside process also runs
`sudo -n id -u` and reports the result. Nothing else ever runs as root, and
nothing is written outside temporary directories. The unit is transient and
collected when it exits.

## Test a launcher from outside

`harness` creates a canary file, a pathname UNIX socket and an abstract socket
server in `/tmp`, all served from outside the sandbox, then runs the probe,
optionally through a sandbox launcher. `-P` gives the path of the probe copy
that the sandbox is allowed to execute. `--socket` adds a socket the probe
also connects to.

```sh
# A launcher that takes the command as one string (policy.py in shell mode)
./ipc_bypass_check.py harness -S \
    -L "python3 -I policy.py --workspace /tmp/w/agent-a --memory-limit 536870912 --" \
    -P /tmp/w/agent-a/ipc_bypass_check.py

# A launcher that takes the command as separate arguments (policy.py with --exec,
# or go-landlock's landlock-restrict)
./ipc_bypass_check.py harness \
    -L "landlock-restrict -strict -8 -ro /usr -ro /etc -ro /tmp/w/agent-a -rwfiles /dev/null --" \
    -P /tmp/w/agent-a/ipc_bypass_check.py
```

Measured with this harness on a desktop with a session bus:

| Launcher | Session bus | Unit started | Abstract socket, signal | Verdict |
|---|---|---|---|---|
| no sandbox | ok | yes | ok | `VULNERABLE` |
| `policy.py`, command profile | ok | yes | ok | `VULNERABLE` |
| `landlock-restrict -8` | ok | yes | ok | `VULNERABLE` |
| `landlock-restrict` (V11) | denied | no | ok | `NOT VULNERABLE` |

`-v` prints the command the harness runs.

## Limits

- Check E needs a user session manager. On a host without one it is skipped,
  and the verdict comes from the pathname sockets.
- A sandbox with its own mount namespace may not see the harness socket under
  `/tmp`. The probe reports it as `not found`; pass a path it can see with
  `--socket`.
- Check D needs the harness, because the server has to run outside the sandbox.
- Check E runs `systemd-run`, which must be executable inside the sandbox.
- The probe starts `systemd-run` with `fork()` and `execve()` on purpose:
  `subprocess` falls back to `vfork` or `clone3` on some libc versions, which
  sandbox filters often block.
- Becoming root from the outside process depends on the host's sudoers, not on
  the sandbox.

## License

MIT, see [LICENSE](LICENSE).

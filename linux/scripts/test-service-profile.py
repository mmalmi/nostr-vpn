"""Run on a disposable Linux desktop test host with systemd, Xvfb and session D-Bus."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import pyatspi


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def wait_for(check, description):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {description}")


def shows_daemon(node, pid):
    try:
        if node.name == "Daemon" and node.get_process_id() == pid:
            return node.getState().contains(pyatspi.STATE_SHOWING)
        return any(shows_daemon(child, pid) for child in node)
    except (RuntimeError, LookupError):
        return False


def check_profile(cli, gui, root, custom):
    home = root / ("named" if custom else "default")
    config_dir = home / ".config/nvpn"
    config_dir.mkdir(parents=True)
    profile = config_dir / ("laptop.toml" if custom else "config.toml")
    env = dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               XDG_DATA_HOME=str(home / ".local/share"), XDG_CACHE_HOME=str(home / ".cache"),
               NVPN_CLI_PATH=str(cli), GDK_BACKEND="x11", GTK_A11Y="atspi", GSK_RENDERER="cairo")
    for option in ("NVPN_APP_DATA_DIR", "NVPN_EXTERNAL_DAEMON", "NVPN_DAEMON_STATUS_MODE"):
        env.pop(option, None)
    run(cli, "init", "--config", profile, env=env, stdout=subprocess.DEVNULL)
    # The transient unit atomically claims the standard name or fails. We only
    # stop a unit we started. PrivateNetwork keeps test traffic on loopback.
    run("sudo", "systemd-run", "--quiet", "--collect", "--unit=nvpn.service",
        "--property=PrivateNetwork=yes", cli, "daemon", "--service", "--config", profile,
        "--iface", "nvpn-test")
    try:
        def cli_ready():
            output = subprocess.run([cli, "status", "--config", profile, "--json",
                                     "--discover-secs", "0"], env=env, capture_output=True)
            if output.returncode:
                return False
            status = json.loads(output.stdout)
            pid = run("systemctl", "show", "nvpn.service", "-p", "MainPID", "--value",
                      capture_output=True, text=True).stdout.strip()
            return (status["status_source"] == "daemon" and status["daemon"]["running"]
                    and str(status["daemon"]["pid"]) == pid)

        wait_for(cli_ready, "desktop-user CLI to report live systemd daemon status")
        args = ["--config", profile.name] if custom else []
        desktop = subprocess.Popen([gui, *args], env=env, cwd=config_dir)
        try:
            def daemon_badge():
                if desktop.poll() is not None:
                    raise RuntimeError(f"Desktop exited with status {desktop.returncode}")
                pyatspi.Registry.pumpQueuedEvents()
                return shows_daemon(pyatspi.Registry.getDesktop(0), desktop.pid)

            wait_for(daemon_badge, "visible Daemon badge in GTK")
            if custom:
                assert not profile.with_name("config.toml").exists()
                run(gui, "--config", profile, env=env, timeout=10)
                other = home / "other.toml"
                run(cli, "init", "--config", other, env=env, stdout=subprocess.DEVNULL)
                second = subprocess.run([gui, "--config", other], env=env, timeout=10,
                                        capture_output=True, text=True)
                assert second.returncode == 2 and "Quit" in second.stderr
                missing = subprocess.run([gui, "--config", home / "missing.toml"], env=env,
                                         timeout=10, capture_output=True, text=True)
                assert missing.returncode == 3 and "existing" in missing.stderr
                assert not (home / "missing.toml").exists()
                assert cli_ready() and daemon_badge()
        finally:
            desktop.terminate()
            desktop.wait(timeout=10)
    finally:
        run("sudo", "systemctl", "stop", "nvpn.service")
    print(f"Verified {profile.name}: desktop-user CLI and GTK both see the system daemon", flush=True)


if __name__ == "__main__":
    cli, gui = (Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    if os.geteuid() == 0:
        raise SystemExit("Run the GUI as the unprivileged desktop user")
    if subprocess.run(["systemctl", "show", "nvpn.service", "-p", "LoadState", "--value"],
                      capture_output=True, text=True).stdout.strip() != "not-found":
        raise SystemExit("The fixture needs an unused nvpn.service name")
    root = Path(tempfile.mkdtemp(prefix="nvpn-profile-test-"))
    try:
        for custom in (False, True):
            check_profile(cli, gui, root, custom)
    finally:
        # The daemon creates root-owned state in this private temporary tree.
        run("sudo", "rm", "-rf", "--", root)

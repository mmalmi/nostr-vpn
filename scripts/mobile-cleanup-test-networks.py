#!/usr/bin/env python3
"""Remove test-created Android Nostr VPN networks while preserving personal ones."""
import argparse
import html
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

TEST_EXACT_NAMES = {
    "Android smoke",
    "Release Linux admin",
    "Release Windows admin",
    "ReleaseDesktopAdmin",
    "Release manual iPhone admin",
    "Release QR iPhone admin",
    "Approval transport diagnostic",
    "QR approval transport diagnostic",
    "Recovery manual",
}
TEST_REGEX = re.compile(r"^(Network \d+|Release .*|.*smoke.*)$")
KEEP_HOST_RE = re.compile(r"\b(mini|vader|tuonela|macbook|sirius|home|work)\b", re.I)


def adb(adb_bin, serial, *args):
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def dump_xml(adb_bin, serial):
    adb(adb_bin, serial, "shell", "uiautomator", "dump", "/sdcard/nvpn-test-cleanup.xml")
    raw = adb(adb_bin, serial, "exec-out", "cat", "/sdcard/nvpn-test-cleanup.xml")
    return ET.fromstring(raw)


def parse_bounds(bounds):
    match = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
    return tuple(int(part) for part in match.groups()) if match else None


def center(box):
    return ((box[0] + box[2]) // 2, (box[1] + box[3]) // 2)


def tap(adb_bin, serial, x, y):
    adb(adb_bin, serial, "shell", "input", "tap", str(x), str(y))


def find_text(root, exact):
    for node in root.iter("node"):
        if html.unescape(node.get("text") or "") == exact:
            return node
    return None


def find_desc(root, exact):
    for node in root.iter("node"):
        if html.unescape(node.get("content-desc") or "") == exact:
            return node
    return None


def find_network_picker(root):
    for parent in root.iter("node"):
        children = list(parent)
        for title, toggle in zip(children, children[1:]):
            if (
                title.get("clickable") == "true"
                and title.get("checkable") != "true"
                and toggle.get("checkable") == "true"
                and any((n.get("content-desc") or "").startswith("Turn VPN ") for n in toggle.iter("node"))
            ):
                texts = [html.unescape(n.get("text") or "") for n in title.iter("node") if n.get("text")]
                name = next((t for t in texts if t != "▾"), "")
                return name, parse_bounds(title.get("bounds"))
    return None, None


def is_test_network(name, all_texts, include_ephemeral_my_network):
    if name in TEST_EXACT_NAMES or TEST_REGEX.match(name):
        return True
    if include_ephemeral_my_network and name == "My Network":
        if any(t != "My Network" and KEEP_HOST_RE.search(t) for t in all_texts):
            return False
        ips = [t for t in all_texts if "10.44." in t]
        return len(ips) <= 2
    return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial", required=True)
    parser.add_argument("--package", default="fi.siriusbusiness.nvpn")
    parser.add_argument("--max-deletes", type=int, default=20)
    parser.add_argument("--include-ephemeral-my-network", action="store_true")
    args = parser.parse_args()

    adb(args.adb, args.serial, "shell", "am", "force-stop", args.package)
    adb(args.adb, args.serial, "shell", "am", "start", "-W", "-n", f"{args.package}/org.nostrvpn.app.MainActivity")
    time.sleep(0.8)

    deleted = 0
    kept_one_my_network = False
    try:
        for _ in range(args.max_deletes):
            root = dump_xml(args.adb, args.serial)
            if find_desc(root, "Create Network") is not None:
                break
            picker_name, picker_box = find_network_picker(root)
            if not picker_name or not picker_box:
                dev_tab = find_desc(root, "Devices tab")
                if dev_tab is not None:
                    tap(args.adb, args.serial, *center(parse_bounds(dev_tab.get("bounds"))))
                    time.sleep(0.35)
                    continue
                break

            # Only Devices lists the devices that tell a real network from a test one.
            dev_tab = find_desc(root, "Devices tab")
            if dev_tab is None:
                break
            tap(args.adb, args.serial, *center(parse_bounds(dev_tab.get("bounds"))))
            time.sleep(0.35)
            root = dump_xml(args.adb, args.serial)
            all_texts = [html.unescape(n.get("text") or "") for n in root.iter("node") if n.get("text")]

            should_delete = is_test_network(
                picker_name, all_texts, args.include_ephemeral_my_network
            )
            if should_delete and picker_name == "My Network" and not kept_one_my_network:
                # Keep one baseline network so subsequent runs avoid empty onboarding.
                kept_one_my_network = True
                should_delete = False

            if not should_delete:
                # Switch to any remaining test-named network in the dropdown.
                tap(args.adb, args.serial, *center(picker_box))
                time.sleep(0.3)
                popup = dump_xml(args.adb, args.serial)
                target = None
                for node in popup.iter("node"):
                    text = html.unescape(node.get("text") or "")
                    box = parse_bounds(node.get("bounds"))
                    if text == f"{picker_name} settings":
                        continue
                    if text and box and (text in TEST_EXACT_NAMES or TEST_REGEX.match(text)):
                        target = box
                        break
                if target is None:
                    adb(args.adb, args.serial, "shell", "input", "keyevent", "KEYCODE_BACK")
                    break
                tap(args.adb, args.serial, *center(target))
                time.sleep(0.35)
                continue

            # Deleting is on the network's own settings page, in the network menu.
            tap(args.adb, args.serial, *center(picker_box))
            time.sleep(0.3)
            settings_node = find_text(dump_xml(args.adb, args.serial), f"{picker_name} settings")
            if settings_node is None:
                break
            tap(args.adb, args.serial, *center(parse_bounds(settings_node.get("bounds"))))
            time.sleep(0.35)
            root = dump_xml(args.adb, args.serial)
            del_node = find_text(root, "Delete network")
            if del_node is None or parse_bounds(del_node.get("bounds"))[3] >= 2100:
                for _ in range(4):
                    adb(args.adb, args.serial, "shell", "input", "swipe", "540", "1700", "540", "600", "200")
                    time.sleep(0.2)
                    root = dump_xml(args.adb, args.serial)
                    del_node = find_text(root, "Delete network")
                    if del_node is not None and parse_bounds(del_node.get("bounds"))[3] < 2100:
                        break
            if del_node is None:
                break
            tap(args.adb, args.serial, *center(parse_bounds(del_node.get("bounds"))))
            time.sleep(0.25)
            root = dump_xml(args.adb, args.serial)
            confirm = find_text(root, "Delete")
            if confirm is None:
                break
            tap(args.adb, args.serial, *center(parse_bounds(confirm.get("bounds"))))
            deleted += 1
            time.sleep(0.25)
    finally:
        adb(args.adb, args.serial, "shell", "rm", "-f", "/sdcard/nvpn-test-cleanup.xml")
        adb(args.adb, args.serial, "shell", "am", "force-stop", args.package)

    print(f"Android test network cleanup removed {deleted} test network(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Read-only, consented physical-device observations; never a release verdict."""
import argparse
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import statistics
import time

PACKAGES = ("fr.bloquepub.app", "fr.bloquepub.app.experimental", "fr.bloquepub.app.experimental.lean")


def adb(*args):
    result = subprocess.run(["adb", *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=20, check=False)
    if result.returncode:
        raise RuntimeError("ADB command failed; check USB debugging and authorization")
    return result.stdout.strip()


def require_physical():
    if adb("get-state") != "device":
        raise RuntimeError("Exactly one authorized Android device is required")
    if adb("shell", "getprop", "ro.kernel.qemu") == "1" or adb("shell", "getprop", "ro.boot.qemu") == "1":
        raise RuntimeError("Emulator is not a physical-device qualification")


def pss(text):
    matches = re.findall(r"TOTAL PSS:\s*(\d+)\b", text)
    if not matches:
        matches = re.findall(r"(?m)^\s*TOTAL\s+(\d+)\s", text)
    if len(matches) != 1 or int(matches[0]) <= 0:
        raise RuntimeError("PSS unavailable or ambiguous; no measurement recorded")
    return int(matches[0])


def pss_categories(text):
    """Optional App Summary PSS columns, never raw dump text or RSS.
    Refuse absent/ambiguous headings and partial results. The platform owns
    the category definitions: these observations are not component attribution.
    """
    starts = list(re.finditer(r"(?m)^\s*App Summary\s*$", text))
    if len(starts) != 1:
        return None
    tail = text[starts[0].end():]
    total = re.search(r"(?m)^\s*(?:TOTAL PSS:|TOTAL:)\s*\d+", tail)
    if not total:
        return None
    summary = tail[:total.start()]
    # Only use a summary explicitly labelled Pss(KB), optionally alongside RSS.
    if not re.search(r"(?m)^\s*Pss\(KB\)(?:\s+Rss\(KB\))?\s*$", summary):
        return None
    fields = {}
    for label, key in (("Java Heap", "java_heap"), ("Native Heap", "native_heap"),
                       ("Code", "code"), ("Stack", "stack"), ("Graphics", "graphics"),
                       ("Private Other", "private_other"), ("System", "system")):
        values = re.findall(r"(?m)^\s*" + label + r":\s*(\d+)(?:[ \t]+\d+)?[ \t]*$", summary)
        if len(values) != 1:
            return None
        fields[key] = int(values[0])
    return fields


def installed_apk_hash(package):
    paths = adb("shell", "pm", "path", package).splitlines()
    if len(paths) != 1 or not re.fullmatch(r"package:/[A-Za-z0-9_./=+~-]+/base\.apk", paths[0]):
        raise RuntimeError("Expected one universal base APK")
    result = adb("shell", "sha256sum", paths[0][len("package:"):])
    match = re.fullmatch(r"([0-9a-f]{64})\s+\S+", result)
    if not match:
        raise RuntimeError("Installed APK hash unavailable")
    return match.group(1)


def process_cpu(text, package):
    # dumpsys cpuinfo reports a percentage over its own observation window,
    # possibly >100% on multicore devices. No other process is retained.
    matches = re.findall(r"(?m)^\s*([0-9]+(?:\.[0-9]+)?)%\s+\d+/"
                         + re.escape(package) + r":\s", text)
    if len(matches) != 1:
        return None
    value = float(matches[0])
    return value if 0 <= value <= 100000 else None


def battery_state(text):
    # Device-wide context only, NOT application power attribution.
    fields = {}
    for key in ("level", "scale", "temperature", "voltage", "status"):
        match = re.findall(r"(?m)^\s*" + key + r":\s*(-?\d+)\s*$", text)
        if len(match) == 1:
            fields[key] = int(match[0])
    if not (0 <= fields.get("level", -1) <= fields.get("scale", 0)
            and fields.get("scale", 0) > 0):
        return None
    return {"level": fields["level"], "scale": fields["scale"],
            "temperature_tenths_c": fields.get("temperature"),
            "voltage_mv": fields.get("voltage"), "android_status": fields.get("status")}


def optional_observation(reader, *args):
    try:
        return reader(adb(*args))
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError):
        return None


def collect(package, samples, interval, expected_sha256, extended=False):
    if package not in PACKAGES or not 1 <= samples <= 60 or not 1 <= interval <= 60:
        raise ValueError("Invalid collection parameters")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("Invalid expected APK digest")
    require_physical()
    sdk = int(adb("shell", "getprop", "ro.build.version.sdk"))
    abi = adb("shell", "getprop", "ro.product.cpu.abi")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", abi):
        raise RuntimeError("Unexpected ABI")
    package_info = adb("shell", "dumpsys", "package", package)
    version = re.search(r"(?m)^\s*versionCode=(\d+)\b", package_info)
    if not version:
        raise RuntimeError("Package unavailable")
    if installed_apk_hash(package) != expected_sha256:
        raise RuntimeError("Installed APK does not match expected SHA256")
    observations = []
    cpu = []
    categories = []
    first_pid = None
    battery_start = optional_observation(battery_state, "shell", "dumpsys", "battery") if extended else None
    started = time.monotonic()
    for index in range(samples):
        pid = adb("shell", "pidof", package)
        if not pid:
            raise RuntimeError("Application process not running")
        if extended:
            if not re.fullmatch(r"[1-9][0-9]*", pid):
                raise RuntimeError("Expected one main process")
            if first_pid is None:
                first_pid = pid
            elif first_pid != pid:
                raise RuntimeError("Application restarted during observations")
        # Extended admission evidence must describe the exact sampled process,
        # not an OEM-dependent package-wide aggregation of multiple processes.
        memory = adb("shell", "dumpsys", "meminfo", pid if extended else package)
        if extended:
            headers = re.findall(r"(?m)^\s*\*\* MEMINFO in pid (\d+) \[([^\]]+)\] \*\*\s*$", memory)
            if headers != [(pid, package)]:
                raise RuntimeError("PSS process header unavailable or ambiguous")
            if adb("shell", "pidof", package) != pid:
                raise RuntimeError("Application restarted during observation")
        observations.append(pss(memory))
        if extended:
            categories.append(pss_categories(memory))
            cpu.append(optional_observation(lambda text: process_cpu(text, package),
                                            "shell", "dumpsys", "cpuinfo"))
        if index + 1 < samples:
            time.sleep(interval)
    if installed_apk_hash(package) != expected_sha256:
        raise RuntimeError("Installed APK changed during observations")
    battery_end = optional_observation(battery_state, "shell", "dumpsys", "battery") if extended else None
    if extended and adb("shell", "pidof", package) != first_pid:
        raise RuntimeError("Application restarted during observations")
    result = {
        "schema": "pepouz-j3-device-v3" if extended else "pepouz-j3-device-v2",
        "apk_sha256": expected_sha256,
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sdk": sdk, "abi": abi, "package": package,
        "version_code": int(version.group(1)),
        "pss_kib": observations,
        "pss_max_kib": max(observations),
        "pss_min_kib": min(observations),
        "pss_median_kib": statistics.median(observations),
        "sample_interval_seconds": interval,
        "status": "OBSERVATIONS_ONLY",
        "unverified": ["VPN packet routing", "filter effectiveness", "battery impact",
                       "latency", "accessibility"],
    }
    if extended:
        values = [v for v in cpu if v is not None]
        result["extended"] = {
            "duration_seconds": round(time.monotonic()-started, 3),
            "pss_category_kib_samples": categories,
            "pss_category_method": "Android App Summary Pss(KB) columns; missing or ambiguous summary is null; not component attribution",
            "cpu_percent_samples": cpu,
            "cpu_percent_max": max(values) if values else None,
            "cpu_method": "Android dumpsys cpuinfo; platform-defined observation windows; main process only",
            "battery_device_start": battery_start,
            "battery_device_end": battery_end,
            "battery_method": "device-wide context only; USB charging may distort levels; no app-specific energy claim",
            "process_continuity_at_samples": True,
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", choices=PACKAGES, default=PACKAGES[1])
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--apk-sha256", required=True)
    parser.add_argument("--consent", action="store_true", required=True)
    parser.add_argument("--phase", choices=("foreground", "background-vpn", "background-stopped"),
                        help="Operator-declared measurement condition; not independently verified")
    parser.add_argument("--extended", action="store_true", help="Collect optional CPU and device-wide battery context")
    args = parser.parse_args()
    if not 1 <= args.samples <= 60 or not 1 <= args.interval <= 60:
        parser.error("samples and interval must be between 1 and 60")
    if not re.fullmatch(r"[0-9a-f]{64}", args.apk_sha256):
        parser.error("Expected lowercase SHA256 of the exact candidate APK")
    report = collect(args.package, args.samples, args.interval, args.apk_sha256, args.extended)
    if args.phase is not None:
        report["operator_declared_phase"] = args.phase
        report["phase_independently_verified"] = False
        threshold = 80 * 1024 if args.phase == "foreground" else 50 * 1024
        report["pss_target_kib"] = threshold
        report["all_samples_below_target"] = report["pss_max_kib"] < threshold
    data = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    with args.output.open("xb") as target:
        target.write(data)
    print("OBSERVATIONS_ONLY SHA256=" + hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()

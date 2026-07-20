"""
printer_fleet_monitor.py

SNMP-based printer monitoring for the fleet -- polls toner/ink levels,
device status, and active alerts (paper jam, out of paper, cover open,
etc.) using the standard Printer-MIB (RFC 3805), which nearly all
network-attached printers support regardless of vendor.

WHY THIS APPROACH: rather than a vendor-specific tool per printer brand
(you have a mix of HP, Canon, and others per the printer audit), Printer-MIB
is a standard that any SNMP-capable printer implements, giving one script
that works across the whole mixed fleet.

DEPENDENCY NOTE: requires current pysnmp (v7+), which is async-only --
older synchronous-API pysnmp releases are no longer installable on modern
Python (verified during development: pysnmp 4.4.12 fails to import on
Python 3.12 due to removed stdlib modules it depends on). This script
wraps the async calls so the rest of the code reads like a normal
synchronous script.

    pip install pysnmp

SNMP VERSION NOTE: this fleet is a mix of devices that answer SNMPv2c and
devices that only answer SNMPv1 (confirmed on-site: a Canon iR-ADV unit
timed out under v2c but responded immediately under v1, even with
identical community string and reachability otherwise -- verified via
ping/TCP success on the same host/path). CommunityData() with no mpModel
argument defaults to mpModel=1 (v2c) in pysnmp, which silently times out
against v1-only devices rather than erroring -- indistinguishable from a
genuine network block unless you test both versions. Every poll below
tries v2c first, then falls back to v1 automatically.

HONEST CAVEAT: while the base OIDs below are standard, some printers report
supply levels in vendor-specific ways (percentage vs. raw units vs.
"unknown" for supplies some models don't expose granularly). Test against
2-3 real printers of each vendor/model in your fleet before trusting this
at scale across all ~50 printers found in the earlier audit.

EMAIL ALERTS: pass --notify to send an email when anything is flagged as
critical (low supply under the threshold, or a readable hard-stop alert
like "toner is out" / "fixing unit needs to be checked"). Requires
--smtp-server and --notify-to at minimum. Uses unauthenticated SMTP
(typical for an internal relay on a corporate network) -- if your relay
requires auth, see the CONFIG section below and add credentials there
rather than on the command line (so they don't end up in shell history
or Task Scheduler logs).

DASHBOARD: pass --dashboard to also (re)generate an HTML dashboard file
next to the JSON output, using the same template built earlier this
session. This lets Task Scheduler produce a fresh, ready-to-open
dashboard on every run instead of requiring manual re-embedding.

Usage:
    python printer_fleet_monitor.py --config printers.json

    python printer_fleet_monitor.py --config printers.json --output report.json
"""

import argparse
import asyncio
import json
import re
import smtplib
import sys
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine, CommunityData, UdpTransportTarget, ContextData,
    ObjectType, ObjectIdentity, get_cmd, next_cmd
)

# ---------------------------------------------------------------------------
# Standard Printer-MIB OIDs (RFC 3805)
# ---------------------------------------------------------------------------
OIDS = {
    "sys_descr":            "1.3.6.1.2.1.1.1.0",
    "hr_printer_status":    "1.3.6.1.2.1.25.3.5.1.1.1",
    "supply_description":   "1.3.6.1.2.1.43.11.1.1.6",
    "supply_max_level":     "1.3.6.1.2.1.43.11.1.1.8",
    "supply_current_level": "1.3.6.1.2.1.43.11.1.1.9",
    "alert_description":    "1.3.6.1.2.1.43.18.1.1.8",
    "marker_life_count":    "1.3.6.1.2.1.43.10.2.1.4.1.1",
}

HR_PRINTER_STATUS_MAP = {1: "other", 2: "unknown", 3: "idle", 4: "printing", 5: "warmup"}
SUPPLY_LEVEL_UNKNOWN = -2
SUPPLY_LEVEL_NOT_APPLICABLE = -3

# mpModel: 0 = SNMPv1, 1 = SNMPv2c. Try v2c first (more common/capable),
# fall back to v1 for devices that only answer that version.
SNMP_VERSIONS_TO_TRY = [(1, "v2c"), (0, "v1")]

# Firmware-side misspellings observed across multiple HP models in this
# fleet (e.g. "Magneta Cartridge HP W2023A" on both PLPTRCSPP02 and
# PLPTRMEPP01) -- this is a typo baked into the device's own SNMP
# response, not something we can fix at the source, so we correct it
# for display only. Add entries here if new devices show the same kind
# of vendor typo.
COSMETIC_SUPPLY_CORRECTIONS = {
    "magneta": "Magenta",
}


def clean_snmp_string(value):
    """Some devices return OCTET STRINGs with a trailing embedded NUL
    byte (observed on GTPTRPPPP01 and PLPTRFNPP02, e.g.
    'Black Cartridge HP 414A (W2020A)\\x00') or irregular internal
    whitespace where a model-number field is normally inserted
    (observed on PLPTREXPP03 and President's Office Printer, e.g.
    'Black Cartridge HP     W2300A'). Strip control characters and
    collapse whitespace so these don't leak into the JSON/dashboard as
    invisible characters or double-spaced labels."""
    s = str(value)
    s = s.replace("\x00", "")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def apply_cosmetic_corrections(name):
    """Fixes known vendor-firmware typos in supply names (see
    COSMETIC_SUPPLY_CORRECTIONS) without disturbing the rest of the
    string."""
    for wrong, right in COSMETIC_SUPPLY_CORRECTIONS.items():
        name = re.sub(re.escape(wrong), right, name, flags=re.IGNORECASE)
    return name


def flag_suspicious_zero_readings(result):
    """When every consumable supply (toner/ink/cartridge -- deliberately
    excluding drum/waste/fuser, which deplete on a different schedule
    and legitimately can sit at 0) reads exactly 0% AND a hard-fault-
    style alert (jam, stuck, drawer/cover open) is active, flag this as
    an unverified reading rather than confirmed-empty.

    WHY: on GTPTRLCPP02 (2026-07-17 poll), all four independent toner
    channels read exactly 0% at the same time as a 'printer stuck-at
    fault' + 'drawer 1 is open' alert. Four independent consumables
    depleting to exactly zero simultaneously is far less likely than
    the device returning a null/zero-filled SNMP response while in a
    fault state -- treat that pattern as 'needs manual verification',
    not 'order four cartridges'."""
    consumables = [
        s for s in result["supplies"]
        if isinstance(s.get("percent"), (int, float))
        and any(k in s["supply"].lower() for k in ("toner", "cartridge", "ink"))
    ]
    if len(consumables) >= 2 and all(s["percent"] == 0 for s in consumables):
        hard_fault_present = any(
            re.search(r"stuck|jam|drawer|cover|fault", a, re.IGNORECASE)
            for a in result.get("active_alerts", [])
        )
        if hard_fault_present:
            result["warnings"].append(
                "All consumable supplies read exactly 0% while a hardware "
                "fault alert is active -- treat as UNVERIFIED (likely a "
                "stale/null SNMP read during the fault state) rather than "
                "confirmed empty. Check the device panel before ordering "
                "replacement cartridges."
            )


async def snmp_get(ip, community, oid, timeout=3, retries=1):
    """Single async SNMP GET, trying v2c then v1. Returns (value, version_used)
    or (None, None) on failure/timeout under both versions."""
    for mp_model, label in SNMP_VERSIONS_TO_TRY:
        error_indication, error_status, error_index, var_binds = await get_cmd(
            SnmpEngine(),
            CommunityData(community, mpModel=mp_model),
            await UdpTransportTarget.create((ip, 161), timeout=timeout, retries=retries),
            ContextData(),
            ObjectType(ObjectIdentity(oid))
        )
        if not error_indication and not error_status:
            return var_binds[0][1], label
    return None, None


async def snmp_walk(ip, community, oid_base, mp_model, timeout=3, retries=1):
    """Walk a table OID (for indexed data like supplies/alerts, one entry
    per row) using a SPECIFIC SNMP version -- caller should pass whichever
    version succeeded during the initial snmp_get, so every subsequent
    call for this device doesn't re-probe both versions per OID."""
    results = []
    target = await UdpTransportTarget.create((ip, 161), timeout=timeout, retries=retries)
    current_oid = ObjectIdentity(oid_base)

    while True:
        error_indication, error_status, error_index, var_binds = await next_cmd(
            SnmpEngine(),
            CommunityData(community, mpModel=mp_model),
            target,
            ContextData(),
            ObjectType(current_oid)
        )
        if error_indication or error_status or not var_binds:
            break

        name, value = var_binds[0]
        oid_str = str(name)
        if not oid_str.startswith(oid_base):
            break  # walked past the subtree we care about

        suffix = oid_str[len(oid_base):].lstrip(".")
        results.append((suffix, value))
        current_oid = ObjectIdentity(oid_str)

        if len(results) > 200:  # safety valve against a runaway walk
            break

    return results


async def poll_printer_async(name, ip, community="public"):
    result = {
        "name": name, "ip": ip, "polled_at": datetime.now().isoformat(),
        "reachable": False, "status": None, "supplies": [],
        "active_alerts": [], "page_count": None, "warnings": [],
        "snmp_version_used": None,
    }

    descr, version_used = await snmp_get(ip, community, OIDS["sys_descr"])
    if descr is None:
        result["warnings"].append(
            "Device did not respond to SNMP under v2c or v1 -- unreachable, "
            "wrong community string, SNMP disabled on this device, or "
            "blocked at the network layer (check both before assuming "
            "the device is down)."
        )
        return result

    result["reachable"] = True
    result["snmp_version_used"] = version_used
    result["device_description"] = clean_snmp_string(descr)

    # mpModel int for whichever version succeeded, reused for every
    # subsequent call against this device (no need to re-probe per OID)
    mp_model = 1 if version_used == "v2c" else 0

    status_raw, _ = await snmp_get(ip, community, OIDS["hr_printer_status"])
    if status_raw is not None:
        try:
            result["status"] = HR_PRINTER_STATUS_MAP.get(int(status_raw), f"unrecognized code {status_raw}")
        except (ValueError, TypeError):
            result["warnings"].append(f"Unexpected status value format: {status_raw}")

    descriptions = dict(await snmp_walk(ip, community, OIDS["supply_description"], mp_model))
    max_levels = dict(await snmp_walk(ip, community, OIDS["supply_max_level"], mp_model))
    current_levels = dict(await snmp_walk(ip, community, OIDS["supply_current_level"], mp_model))

    for suffix, desc_value in descriptions.items():
        supply_name = apply_cosmetic_corrections(clean_snmp_string(desc_value))
        current = current_levels.get(suffix)
        maximum = max_levels.get(suffix)
        entry = {"supply": supply_name, "raw_current": None, "raw_max": None, "percent": None}

        try:
            current_int = int(current) if current is not None else None
            max_int = int(maximum) if maximum is not None else None
            entry["raw_current"] = current_int
            entry["raw_max"] = max_int

            if current_int is None:
                entry["percent"] = "not reported by device this poll (partial SNMP walk mismatch)"
            elif current_int == SUPPLY_LEVEL_UNKNOWN:
                entry["percent"] = "unknown (device does not report this supply granularly)"
            elif current_int == SUPPLY_LEVEL_NOT_APPLICABLE:
                entry["percent"] = "not applicable"
            elif max_int and max_int > 0:
                entry["percent"] = round((current_int / max_int) * 100, 1)
            else:
                entry["percent"] = "unable to calculate -- max capacity not reported"
        except (ValueError, TypeError):
            result["warnings"].append(
                f"Could not parse supply level for '{supply_name}' -- "
                f"raw values: current={current}, max={maximum}"
            )

        result["supplies"].append(entry)

    alerts = await snmp_walk(ip, community, OIDS["alert_description"], mp_model)
    result["active_alerts"] = [clean_snmp_string(v) for _, v in alerts]
    result["active_alerts"] = [a for a in result["active_alerts"] if a]

    page_count, _ = await snmp_get(ip, community, OIDS["marker_life_count"])
    if page_count is not None:
        try:
            result["page_count"] = int(page_count)
        except (ValueError, TypeError):
            pass

    flag_suspicious_zero_readings(result)

    return result


def classify_alert_text(text):
    """Same classification used in the executive dashboard, kept here too
    so the email alert and the dashboard never disagree about what counts
    as 'critical' vs. a bare, undecoded vendor code."""
    t = text.strip()
    is_bare_code = bool(re.match(r"^\d+$", t))
    is_info_only = "sleep mode" in t.lower()
    return t, is_bare_code, is_info_only


def is_hard_stop(alert_text):
    t = alert_text.lower()
    return bool(re.search(r"\bout\b|needs to be replaced\.$|checked\.$|verylowcontinue", t))


def build_critical_summary(all_results, low_toner_threshold):
    """Returns a list of plain-language critical lines, and the names of
    unreachable devices -- used for both the email and to decide whether
    an email is warranted at all."""
    critical_lines = []
    unreachable = []

    for r in all_results:
        if not r["reachable"]:
            unreachable.append(r["name"])
            continue

        for alert in r.get("active_alerts", []):
            text, is_bare, is_info = classify_alert_text(alert)
            if is_info or is_bare:
                continue  # undecoded vendor codes are not alarmed on
            if is_hard_stop(text):
                critical_lines.append(f"{r['name']}: {text.rstrip('.')}")

        for supply in r.get("supplies", []):
            pct = supply.get("percent")
            if isinstance(pct, (int, float)) and pct < low_toner_threshold:
                critical_lines.append(
                    f"{r['name']}: {supply['supply']} at {pct}% (below {low_toner_threshold}% threshold)")

    return critical_lines, unreachable


def send_alert_email(smtp_server, smtp_port, mail_from, mail_to,
                      critical_lines, unreachable, total_devices,
                      smtp_user=None, smtp_password=None, use_tls=False):
    """Sends a plain-text summary email. Uses unauthenticated SMTP by
    default (typical for an internal relay) -- pass smtp_user/password
    and use_tls=True if your relay requires authentication."""
    subject = f"Printer Fleet Alert: {len(critical_lines)} critical, {len(unreachable)} offline"

    lines = [f"Printer fleet check -- {datetime.now().strftime('%Y-%m-%d %H:%M')}", ""]
    lines.append(f"{total_devices} devices monitored.")
    lines.append("")

    if critical_lines:
        lines.append(f"NEEDS ATTENTION NOW ({len(critical_lines)}):")
        for line in critical_lines:
            lines.append(f"  - {line}")
        lines.append("")

    if unreachable:
        lines.append(f"OFFLINE / NOT RESPONDING ({len(unreachable)}):")
        for name in unreachable:
            lines.append(f"  - {name}")
        lines.append("")

    lines.append("See the dashboard for full details.")
    body = "\n".join(lines)

    msg = MIMEMultipart()
    msg["From"] = mail_from
    msg["To"] = mail_to
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    with smtplib.SMTP(smtp_server, smtp_port, timeout=15) as server:
        if use_tls:
            server.starttls()
        if smtp_user and smtp_password:
            server.login(smtp_user, smtp_password)
        server.sendmail(mail_from, mail_to.split(","), msg.as_string())


DASHBOARD_TEMPLATE_MARKER = "__REPORT_DATA__"


def generate_dashboard(all_results, template_path, output_path):
    """Reads the dashboard HTML template (built earlier) and embeds the
    freshly-polled data into it, so Task Scheduler produces a ready-to-
    open dashboard on every run instead of requiring manual re-embedding."""
    template_file = Path(template_path)
    if not template_file.exists():
        print(f"  [dashboard] Template not found at {template_path} -- skipping dashboard generation.")
        return

    html = template_file.read_text(encoding="utf-8")
    if DASHBOARD_TEMPLATE_MARKER not in html:
        print(f"  [dashboard] Marker '{DASHBOARD_TEMPLATE_MARKER}' not found in template -- "
              f"is this the right template file? Skipping.")
        return

    html = html.replace(DASHBOARD_TEMPLATE_MARKER, json.dumps(all_results, default=str))
    Path(output_path).write_text(html, encoding="utf-8")
    print(f"  [dashboard] Wrote {output_path}")


def poll_printer(name, ip, community="public"):
    """Synchronous wrapper so the rest of the script doesn't need to know
    or care that pysnmp is async-only in current versions."""
    return asyncio.run(poll_printer_async(name, ip, community))


def main():
    parser = argparse.ArgumentParser(description="SNMP printer fleet monitor")
    parser.add_argument("--config", required=True,
                         help='JSON file: [{"name": "...", "ip": "...", "community": "public"}, ...]')
    parser.add_argument("--output", default="printer_status_report.json")
    parser.add_argument("--low-toner-threshold", type=float, default=15.0,
                         help="Percent below which to flag low toner")

    # --- Dashboard generation ---
    parser.add_argument("--dashboard", action="store_true",
                         help="Also generate an HTML dashboard from this poll")
    parser.add_argument("--dashboard-template", default="printer_dashboard_template.html",
                         help="Path to the dashboard HTML template (must contain the __REPORT_DATA__ marker)")
    parser.add_argument("--dashboard-output", default="printer_dashboard.html",
                         help="Path to write the generated dashboard HTML")

    # --- Email alerts ---
    parser.add_argument("--notify", action="store_true",
                         help="Send an email if anything critical or offline is found")
    parser.add_argument("--smtp-server", default=None, help="SMTP relay hostname")
    parser.add_argument("--smtp-port", type=int, default=25, help="SMTP port (default 25)")
    parser.add_argument("--smtp-user", default=None, help="SMTP username, if your relay requires auth")
    parser.add_argument("--smtp-password", default=None, help="SMTP password, if your relay requires auth")
    parser.add_argument("--smtp-tls", action="store_true", help="Use STARTTLS (needed if using auth)")
    parser.add_argument("--notify-from", default=None, help="From address for alert emails")
    parser.add_argument("--notify-to", default=None, help="Recipient address(es), comma-separated")

    args = parser.parse_args()

    # utf-8-sig strips a UTF-8 byte-order-mark if present (common when the
    # config file was written by PowerShell's Set-Content -Encoding UTF8,
    # which prepends a BOM in Windows PowerShell 5.1) -- and works fine on
    # files with no BOM too, so this is safe either way.
    with open(args.config, encoding="utf-8-sig") as f:
        printers = json.load(f)

    all_results = []
    flagged = []

    for p in printers:
        name, ip = p["name"], p["ip"]
        community = p.get("community", "public")

        print(f"Polling {name} ({ip})...")
        result = poll_printer(name, ip, community)
        all_results.append(result)

        if not result["reachable"]:
            flagged.append(f"{name}: UNREACHABLE via SNMP")
            continue

        for supply in result["supplies"]:
            pct = supply["percent"]
            if isinstance(pct, (int, float)) and pct < args.low_toner_threshold:
                flagged.append(f"{name}: LOW SUPPLY -- {supply['supply']} at {pct}%")

        for alert in result["active_alerts"]:
            flagged.append(f"{name}: ACTIVE ALERT -- {alert}")

    with open(args.output, "w") as f:
        json.dump(all_results, f, indent=2, default=str)

    print(f"\n{'='*60}\nPolled {len(printers)} printer(s). Full results -> {args.output}\n{'='*60}")

    if flagged:
        print(f"\n{len(flagged)} item(s) need attention:\n")
        for item in flagged:
            print(f"  - {item}")
    else:
        print("\nNo issues flagged.")

    if args.dashboard:
        generate_dashboard(all_results, args.dashboard_template, args.dashboard_output)

    if args.notify:
        critical_lines, unreachable = build_critical_summary(all_results, args.low_toner_threshold)
        if critical_lines or unreachable:
            missing = [a for a in ("smtp_server", "notify_from", "notify_to") if getattr(args, a) is None]
            if missing:
                print(f"\n[notify] --notify was set but missing required argument(s): "
                      f"{', '.join('--' + m.replace('_', '-') for m in missing)} -- email NOT sent.")
            else:
                try:
                    send_alert_email(
                        args.smtp_server, args.smtp_port, args.notify_from, args.notify_to,
                        critical_lines, unreachable, len(printers),
                        smtp_user=args.smtp_user, smtp_password=args.smtp_password,
                        use_tls=args.smtp_tls,
                    )
                    print(f"\n[notify] Alert email sent to {args.notify_to} "
                          f"({len(critical_lines)} critical, {len(unreachable)} offline).")
                except Exception as e:
                    print(f"\n[notify] FAILED to send alert email: {e}")
        else:
            print("\n[notify] Nothing critical or offline -- no email sent.")


if __name__ == "__main__":
    main()
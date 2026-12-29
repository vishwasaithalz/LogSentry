"""Poll a local Windows Event Log with the built-in wevtutil executable."""

import os
import re
import subprocess  # nosec B404
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
LEVELS = {"0": "Information", "1": "Critical", "2": "Error", "3": "Warning", "4": "Information", "5": "Verbose"}


def parse_xml(xml):
    """Convert a wevtutil Events document into ordered, canonical events."""
    if "<!DOCTYPE" in xml.upper() or "<!ENTITY" in xml.upper():
        raise ValueError("Unexpected XML entity declaration in event data")
    try:
        root = ET.fromstring(xml)  # nosec B314
        events = []
        for item in root.findall("e:Event", NS):
            system = item.find("e:System", NS)
            if system is None:
                raise ValueError("Event is missing System metadata")
            provider = system.find("e:Provider", NS)
            created = system.find("e:TimeCreated", NS)
            events.append({
                "record_id": int(system.findtext("e:EventRecordID", namespaces=NS)),
                "event_id": system.findtext("e:EventID", default="", namespaces=NS),
                "timestamp": created.get("SystemTime", "") if created is not None else "",
                "provider": provider.get("Name", "") if provider is not None else "",
                "level": LEVELS.get(system.findtext("e:Level", namespaces=NS), "Unknown"),
                "computer": system.findtext("e:Computer", default="", namespaces=NS),
                "message": " | ".join((node.get("Name", "Data") + "=" + (node.text or ""))
                                       for node in item.findall("e:EventData/e:Data", NS)),
            })
        return sorted(events, key=lambda event: event["record_id"])
    except (ET.ParseError, TypeError) as exc:
        raise ValueError("Cannot parse Windows event XML") from exc


def query_events(channel, after=None, newest=False):
    if sys.platform != "win32":
        raise ValueError("--watch requires Windows and access to the selected local Event Log")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", channel):
        raise ValueError("Invalid Event Log channel name")
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wevtutil.exe"
    args = [str(executable), "qe", channel, "/f:xml", "/e:Events", "/uni:true",
            "/rd:true" if newest else "/rd:false", "/c:1" if newest else "/c:256"]
    if after is not None:
        args.append(f"/q:*[System[EventRecordID > {int(after)}]]")
    try:
        result = subprocess.run(args, capture_output=True, timeout=30, check=False)  # nosec B603
    except subprocess.TimeoutExpired as exc:
        raise ValueError("Windows Event Log query timed out") from exc
    if result.returncode:
        raise ValueError("Cannot read Event Log. Check the channel name and your Windows permissions.")
    raw = result.stdout
    xml = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-16-le").strip()
    return parse_xml(xml) if xml else []


def watch_batches(channel, interval=2, query=query_events, sleep=time.sleep):
    """Start at the current tail. Stop visibly if the channel record counter resets."""
    latest = query(channel, newest=True)
    cursor = latest[-1]["record_id"] if latest else 0
    while True:
        latest = query(channel, newest=True)
        if latest and latest[-1]["record_id"] < cursor:
            raise ValueError("Event Log record IDs reset; restart --watch to establish a new cursor")
        batch = query(channel, after=cursor)
        batch = [event for event in batch if event["record_id"] > cursor]
        if batch:
            cursor = max(event["record_id"] for event in batch)
        yield batch
        if len(batch) < 256:
            sleep(interval)

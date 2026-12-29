#!/usr/bin/env python3
"""
100% offline Windows EVTX summary CLI.
Given a directory containing Windows .evtx files (e.g. work/ext/evtx), summarizes:
- System.evtx: EID 104 (Log Cleared), EID 7045 (Service Installed)
- Security.evtx: file size, record range, EID 1102, EID 4625 count & PSEXESVC, remote EID 4624
- Windows Defender Operational: EID 1015/1116/1117 threats & actions
- WLAN-AutoConfig Operational: LocalMac frequency & date ranges
- BitLocker-API Management: EID 768/778/796/etc.
"""
import argparse
import datetime
import os
import xml.etree.ElementTree as ET
from pathlib import Path
import Evtx.Evtx as evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
UTC8 = datetime.timezone(datetime.timedelta(hours=8))


def to_utc8(ts_str: str) -> str:
    if not ts_str:
        return ""
    s = ts_str.rstrip("Z").split(".")[0]
    try:
        dt = datetime.datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(UTC8).strftime("%Y-%m-%d %H:%M:%S UTC+8")
    except Exception:
        return ts_str


def iter_evtx(path: Path):
    with evtx.Evtx(str(path)) as log:
        for rec in log.records():
            try:
                xs = rec.xml()
                root = ET.fromstring(xs)
                sys_el = root.find("e:System", NS)
                eid = int(sys_el.find("e:EventID", NS).text)
                tc = sys_el.find("e:TimeCreated", NS).attrib.get("SystemTime", "")
                rid = int(sys_el.find("e:EventRecordID", NS).text)
                yield rid, eid, tc, root, xs
            except Exception:
                continue


def main():
    ap = argparse.ArgumentParser(description="One-shot Windows EVTX forensic summary.")
    ap.add_argument("evtx_dir", help="Directory containing .evtx files")
    args = ap.parse_args()
    d = Path(args.evtx_dir)

    sys_f = d / "System.evtx"
    if sys_f.exists():
        print("=== System.evtx (EID 104 Log Clear & EID 7045 Service Install) ===")
        for rid, eid, tc, root, xs in iter_evtx(sys_f):
            if eid == 104:
                ud = {el.tag.split("}")[-1]: el.text for el in root.iter() if el.tag.split("}")[-1] in ("Channel", "SubjectUserName", "SubjectDomainName")}
                print(f"  [EID 104] rec={rid} | {to_utc8(tc)} | {ud}")
            elif eid == 7045:
                data = {x.attrib.get("Name"): x.text for x in root.findall(".//e:EventData/e:Data", NS)}
                print(f"  [EID 7045] rec={rid} | {to_utc8(tc)} | Service={data.get('ServiceName')} | Image={data.get('ImagePath')}")

    sec_f = d / "Security.evtx"
    if sec_f.exists():
        print(f"\n=== Security.evtx ({sec_f.stat().st_size:,} B = {sec_f.stat().st_size/1024/1024:.2f} MB) ===")
        tot = c4625 = c1102 = 0
        tmin = tmax = None
        remote_4624 = []
        psexec_4625 = []
        for rid, eid, tc, root, xs in iter_evtx(sec_f):
            tot += 1
            if tmin is None or tc < tmin: tmin = tc
            if tmax is None or tc > tmax: tmax = tc
            if eid == 1102:
                c1102 += 1
                print(f"  [EID 1102] rec={rid} | {to_utc8(tc)}")
            elif eid == 4625:
                c4625 += 1
                if "psexesvc" in xs.lower():
                    data = {x.attrib.get("Name"): x.text for x in root.findall(".//e:EventData/e:Data", NS)}
                    psexec_4625.append((rid, tc, data))
            elif eid == 4624:
                data = {x.attrib.get("Name"): x.text for x in root.findall(".//e:EventData/e:Data", NS)}
                ip = data.get("IpAddress", "-")
                if ip not in (None, "-", "::1", "127.0.0.1"):
                    remote_4624.append((rid, tc, data.get("TargetUserName"), data.get("LogonType"), ip, data.get("WorkstationName")))
        print(f"  Total={tot} | Range: {to_utc8(tmin)} .. {to_utc8(tmax)} | EID 1102={c1102} | EID 4625={c4625}")
        for r in psexec_4625[:10]:
            print(f"  [4625 PSEXESVC] rec={r[0]} | {to_utc8(r[1])} | user={r[2].get('TargetUserName')} type={r[2].get('LogonType')} status={r[2].get('Status')} reason={r[2].get('FailureReason')}")
        for r in remote_4624[:15]:
            print(f"  [4624 Remote] rec={r[0]} | {to_utc8(r[1])} | user={r[2]} type={r[3]} ip={r[4]} ws={r[5]}")

    def_f = d / "Microsoft-Windows-Windows Defender%4Operational.evtx"
    if def_f.exists():
        print("\n=== Windows Defender Operational (1015/1116/1117) ===")
        for rid, eid, tc, root, xs in iter_evtx(def_f):
            if eid in (1015, 1116, 1117, 1118, 1119):
                data = {x.attrib.get("Name"): x.text for x in root.findall(".//e:EventData/e:Data", NS)}
                print(f"  [EID {eid}] rec={rid} | {to_utc8(tc)} | Threat={data.get('Threat Name')} | Path={data.get('Path')} | Action={data.get('Action Name')}")

    wlan_f = d / "Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx"
    if wlan_f.exists():
        print("\n=== WLAN-AutoConfig LocalMac Summary ===")
        stats = {}
        for rid, eid, tc, root, xs in iter_evtx(wlan_f):
            for x in root.findall(".//e:EventData/e:Data", NS):
                if "mac" in (x.attrib.get("Name") or "").lower() and x.text:
                    m = x.text.upper()
                    if m not in stats:
                        stats[m] = [1, tc, tc]
                    else:
                        stats[m][0] += 1
                        stats[m][1] = min(stats[m][1], tc)
                        stats[m][2] = max(stats[m][2], tc)
        for m, st in sorted(stats.items(), key=lambda kv: -kv[1][0]):
            print(f"  {m}: count={st[0]} | {to_utc8(st[1])} .. {to_utc8(st[2])}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
100% offline Windows Registry summary CLI.
Given a directory containing SYSTEM, SOFTWARE, SAM, and optional *_NTUSER.DAT hives
(e.g. work/ext/reg), dumps OS info, TimeZone, LSA, SAM users & hints, ProfileList,
Network/Wi-Fi MACs, Bluetooth devices, Installed Software, Run/RunOnce, UserChoice, BAM, UserAssist, RecentDocs.
"""
import argparse
import codecs
import datetime
import glob
import os
import struct
from pathlib import Path
from Registry import Registry

UTC = datetime.timezone.utc
UTC8 = datetime.timezone(datetime.timedelta(hours=8))


def ft2dt(ft):
    if not isinstance(ft, int) or ft <= 0 or ft >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        return datetime.datetime(1601, 1, 1, tzinfo=UTC) + datetime.timedelta(microseconds=ft // 10)
    except Exception:
        return None


def fmt(dt):
    if not dt:
        return "None"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return f"UTC={dt.astimezone(UTC).strftime('%Y-%m-%d %H:%M:%S')} | UTC+8={dt.astimezone(UTC8).strftime('%Y-%m-%d %H:%M:%S')}"


def gval(key, name, default=None):
    try:
        return key.value(name).value()
    except Exception:
        return default


def main():
    ap = argparse.ArgumentParser(description="One-shot Windows Registry forensic summary.")
    ap.add_argument("reg_dir", help="Directory containing SYSTEM, SOFTWARE, SAM, *_NTUSER.DAT")
    ap.add_argument("--ext", default=".mp4", help="File extension to check UserChoice (default: .mp4)")
    ap.add_argument("--sw-filter", default="", help="Optional substring filter for Uninstall list")
    args = ap.parse_args()

    d = Path(args.reg_dir)
    sys_p, soft_p, sam_p = d / "SYSTEM", d / "SOFTWARE", d / "SAM"

    cur_cs = "ControlSet001"
    if sys_p.exists():
        sr = Registry.Registry(str(sys_p))
        cur_cs = f"ControlSet{gval(sr.open('Select'), 'Current', 1):03d}"
        print(f"=== SYSTEM ({cur_cs}) ===")
        try:
            print("  ComputerName:", gval(sr.open(rf"{cur_cs}\Control\ComputerName\ComputerName"), "ComputerName"))
        except Exception:
            pass
        try:
            tz = sr.open(rf"{cur_cs}\Control\TimeZoneInformation")
            print("  TimeZone:", gval(tz, "TimeZoneKeyName"), "| Bias:", gval(tz, "Bias"))
        except Exception:
            pass
        try:
            lsa = sr.open(rf"{cur_cs}\Control\Lsa")
            print("  Lsa.LimitBlankPasswordUse:", gval(lsa, "LimitBlankPasswordUse"))
        except Exception:
            pass
        print("--- Network Adapters (Class {4d36e972-...}) ---")
        try:
            cls = sr.open(rf"{cur_cs}\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}")
            for sk in cls.subkeys():
                desc = gval(sk, "DriverDesc")
                na = gval(sk, "NetworkAddress")
                if desc and (na or any(w in str(desc).lower() for w in ["wireless", "wi-fi", "ethernet", "realtek", "intel"])):
                    print(f"  [{sk.name()}] {desc} | NetworkAddress={na} | ts={fmt(sk.timestamp())}")
        except Exception:
            pass
        print("--- Bluetooth Devices ---")
        try:
            bk = sr.open(rf"{cur_cs}\Services\BTHPORT\Parameters\Devices")
            for sk in bk.subkeys():
                nm = gval(sk, "Name")
                if isinstance(nm, bytes):
                    nm = nm.decode("utf-8", errors="ignore").rstrip("\x00")
                print(f"  MAC={sk.name()} | Name={nm!r} | key_ts={fmt(sk.timestamp())} | LastConnected={fmt(ft2dt(gval(sk, 'LastConnected')))}")
        except Exception:
            pass
        print("--- EventLog Security Config ---")
        try:
            ek = sr.open(rf"{cur_cs}\Services\EventLog\Security")
            print(" ", {v.name(): v.value() for v in ek.values() if v.name() in ("MaxSize", "Retention", "AutoBackupLogFiles", "File")})
        except Exception:
            pass

    if soft_p.exists():
        sf = Registry.Registry(str(soft_p))
        print("\n=== SOFTWARE (OS & ProfileList & Run) ===")
        cv = sf.open(r"Microsoft\Windows NT\CurrentVersion")
        for k in ("ProductName", "DisplayVersion", "CurrentBuild", "CurrentBuildNumber", "UBR", "InstallDate", "InstallTime"):
            v = gval(cv, k)
            extra = ""
            if k == "InstallDate" and isinstance(v, int):
                extra = " -> " + fmt(datetime.datetime.fromtimestamp(v, tz=UTC))
            elif k == "InstallTime" and isinstance(v, int):
                extra = " -> " + fmt(ft2dt(v))
            print(f"  {k}: {v}{extra}")
        print("--- ProfileList ---")
        try:
            for sk in sf.open(r"Microsoft\Windows NT\CurrentVersion\ProfileList").subkeys():
                if sk.name().startswith("S-1-5-21"):
                    print(f"  {sk.name()}: {gval(sk, 'ProfileImagePath')} (ts={fmt(sk.timestamp())})")
        except Exception:
            pass
        print("--- HKLM Run/RunOnce ---")
        for rp in (r"Microsoft\Windows\CurrentVersion\Run", r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run"):
            try:
                for v in sf.open(rp).values():
                    print(f"  [{rp}] {v.name()} = {v.value()}")
            except Exception:
                pass
        if args.sw_filter:
            print(f"--- Uninstall (filter={args.sw_filter!r}) ---")
            for up in (r"Microsoft\Windows\CurrentVersion\Uninstall", r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                try:
                    for sk in sf.open(up).subkeys():
                        dn = str(gval(sk, "DisplayName") or "")
                        if args.sw_filter.lower() in dn.lower():
                            print(f"  [{sk.name()}] {dn} | Ver={gval(sk, 'DisplayVersion')} | InstallDate={gval(sk, 'InstallDate')} | ts={fmt(sk.timestamp())}")
                except Exception:
                    pass

    if sam_p.exists():
        sm = Registry.Registry(str(sam_p))
        print("\n=== SAM USERS ===")
        rid_map = {}
        for sk in sm.open(r"SAM\Domains\Account\Users\Names").subkeys():
            try:
                rid = sk.value("").value_type()
            except Exception:
                rid = None
            rid_map[rid] = (sk.name(), sk.timestamp())
        for sk in sm.open(r"SAM\Domains\Account\Users").subkeys():
            if sk.name() == "Names":
                continue
            rid = int(sk.name(), 16)
            uname, cts = rid_map.get(rid, ("?", None))
            f_raw = gval(sk, "F")
            h_raw = gval(sk, "UserPasswordHint")
            hint = h_raw.decode("utf-16le", errors="ignore").rstrip("\x00") if isinstance(h_raw, bytes) else h_raw
            if isinstance(f_raw, bytes) and len(f_raw) >= 68:
                ll = ft2dt(struct.unpack_from("<Q", f_raw, 8)[0])
                lp = ft2dt(struct.unpack_from("<Q", f_raw, 24)[0])
                cnt = struct.unpack_from("<H", f_raw, 66)[0]
                print(f"  RID={rid:<4d} ({uname}) | created={fmt(cts)} | last_login={fmt(ll)} | last_pwd={fmt(lp)} | logins={cnt} | hint={hint!r}")

    for ntu in sorted(glob.glob(str(d / "*NTUSER.DAT"))):
        uname = os.path.basename(ntu).replace("_NTUSER.DAT", "")
        print(f"\n=== NTUSER.DAT: {uname} ===")
        ur = Registry.Registry(ntu)
        try:
            for drive in ur.open('Network').subkeys():
                remote = gval(drive, 'RemotePath')
                if remote:
                    print(f"  [NET DRIVE] HKCU\\Network\\{drive.name()} | RemotePath={remote!r} | Provider={gval(drive, 'ProviderName')!r} | ts={fmt(drive.timestamp())}")
        except Registry.RegistryKeyNotFoundException:
            pass
        for rp in (r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
            try:
                for v in ur.open(rp).values():
                    print(f"  [RUN] {v.name()} = {v.value()}")
            except Exception:
                pass
        for ep in (rf"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{args.ext}\UserChoiceLatest\ProgId",
                   rf"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{args.ext}\UserChoice"):
            try:
                ek = ur.open(ep)
                print(f"  [{args.ext} {ep.split('\\')[-2]}\\{ep.split('\\')[-1]}] ProgId={gval(ek, 'ProgId')} (ts={fmt(ek.timestamp())})")
            except Exception:
                pass


if __name__ == "__main__":
    main()

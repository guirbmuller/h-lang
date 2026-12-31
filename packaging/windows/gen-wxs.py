#!/usr/bin/env python3
"""Generate a per-user WiX v5 (.wxs) definition and LICENSE.rtf for H on Windows."""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import uuid
import xml.etree.ElementTree as ET


WIX_NS = "http://wixtoolset.org/schemas/v4/wxs"
UI_NS = "http://wixtoolset.org/schemas/v4/wxs/ui"

# Stable upgrade code shared across all H Windows MSI releases so MajorUpgrade
# cleanly replaces older installed versions in place.
H_UPGRADE_CODE = "6F4C9B3A-7E2D-4C11-9A55-2B8E1D04C5E7"
H_GUID_NAMESPACE = uuid.UUID("a4b8d19e-3f62-4e77-92c0-5d81e6f03b42")


def make_id(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    return f"{prefix}_{digest}"


def make_guid(key: str) -> str:
    return str(uuid.uuid5(H_GUID_NAMESPACE, key)).upper()


def msi_version(ver: str) -> str:
    base = ver.strip().lstrip("v").split("-", 1)[0]
    parts = base.split(".")
    if len(parts) < 3 or not all(p.isdigit() for p in parts[:3]):
        raise ValueError(f"Expected semver version X.Y.Z, got {ver!r}")
    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2])
    if not (0 <= major <= 255 and 0 <= minor <= 255 and 0 <= patch <= 65535):
        raise ValueError(f"Version out of MSI bounds: {major}.{minor}.{patch}")
    return f"{major}.{minor}.{patch}.0"


def rtf_escape(text: str) -> str:
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "{":
            out.append("\\{")
        elif ch == "}":
            out.append("\\}")
        elif code > 127:
            # RTF signed 16-bit unicode escape with ASCII fallback.
            if code <= 32767:
                out.append(f"\\u{code}?")
            else:
                out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def write_license_rtf(license_path: pathlib.Path, out_rtf: pathlib.Path) -> None:
    raw = license_path.read_text(encoding="utf-8", errors="replace")
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = raw.split("\n")
    body = "\\par\n".join(rtf_escape(line) for line in lines)
    rtf = (
        "{\\rtf1\\ansi\\deff0"
        "{\\fonttbl{\\f0\\fmodern\\fcharset0 Consolas;}{\\f1\\fswiss\\fcharset0 Segoe UI;}}"
        "\\viewkind4\\uc1\\pard\\f0\\fs18\n"
        f"{body}\\par\n"
        "}\n"
    )
    out_rtf.parent.mkdir(parents=True, exist_ok=True)
    out_rtf.write_text(rtf, encoding="ascii", errors="replace")


def generate_wxs(
    src_dir: pathlib.Path,
    version: str,
    out_wxs: pathlib.Path,
    license_rtf: pathlib.Path,
    source_prefix: str | None = None,
) -> dict[str, int]:
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {src_dir}")

    msi_ver = msi_version(version)
    display_ver = version.strip().lstrip("v")

    ET.register_namespace("", WIX_NS)
    ET.register_namespace("ui", UI_NS)

    wix = ET.Element(f"{{{WIX_NS}}}Wix")
    pkg = ET.SubElement(
        wix,
        f"{{{WIX_NS}}}Package",
        {
            "Name": f"H Programming Language {display_ver}",
            "Manufacturer": "H Project",
            "Version": msi_ver,
            "UpgradeCode": H_UPGRADE_CODE,
            "Scope": "perUser",
            "Language": "1033",
        },
    )

    ET.SubElement(
        pkg,
        f"{{{WIX_NS}}}SummaryInformation",
        {
            "Description": f"H Programming Language toolchain ({display_ver}, x86_64)",
            "Manufacturer": "H Project",
        },
    )

    ET.SubElement(
        pkg,
        f"{{{WIX_NS}}}MajorUpgrade",
        {
            "AllowSameVersionUpgrades": "yes",
            "DowngradeErrorMessage": "A newer version of [ProductName] is already installed.",
        },
    )

    ET.SubElement(pkg, f"{{{WIX_NS}}}MediaTemplate", {"EmbedCab": "yes"})

    ET.SubElement(
        pkg,
        f"{{{WIX_NS}}}Property",
        {
            "Id": "WIXUI_EXITDIALOGOPTIONALTEXT",
            "Value": (
                "Open a new terminal and run 'hlc --version' to verify. "
                "Linking Windows executables requires Visual Studio Build Tools "
                "(Desktop development with C++) or MinGW-w64 (--linker gnu)."
            ),
        },
    )
    ET.SubElement(
        pkg,
        f"{{{WIX_NS}}}Property",
        {
            "Id": "ARPURLINFOABOUT",
            "Value": "https://h-lang.dev",
        },
    )
    ET.SubElement(
        pkg,
        f"{{{WIX_NS}}}WixVariable",
        {
            "Id": "WixUILicenseRtf",
            "Value": str(license_rtf).replace("/", "\\"),
        },
    )
    ET.SubElement(
        pkg,
        f"{{{UI_NS}}}WixUI",
        {
            "Id": "WixUI_InstallDir",
            "InstallDirectory": "INSTALLFOLDER",
        },
    )

    std_dir = ET.SubElement(pkg, f"{{{WIX_NS}}}StandardDirectory", {"Id": "LocalAppDataFolder"})
    install_dir = ET.SubElement(std_dir, f"{{{WIX_NS}}}Directory", {"Id": "INSTALLFOLDER", "Name": "h"})

    dir_elems: dict[str, ET.Element] = {"": install_dir}
    dir_ids: dict[str, str] = {"": "INSTALLFOLDER"}
    comp_ids: list[str] = []
    file_count = 0

    def ensure_dir(rel_dir_posix: str) -> tuple[str, ET.Element]:
        if rel_dir_posix in dir_elems:
            return dir_ids[rel_dir_posix], dir_elems[rel_dir_posix]
        parent_rel, _, name = rel_dir_posix.rpartition("/")
        parent_id, parent_elem = ensure_dir(parent_rel)
        did = make_id("D", rel_dir_posix)
        de = ET.SubElement(parent_elem, f"{{{WIX_NS}}}Directory", {"Id": did, "Name": name})
        dir_elems[rel_dir_posix] = de
        dir_ids[rel_dir_posix] = did
        return did, de

    # Walk files deterministically.
    all_files = sorted(
        (p for p in src_dir.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(src_dir).as_posix(),
    )
    if not all_files:
        raise ValueError(f"Source directory contains no files: {src_dir}")

    # Track every directory and ancestor so every created directory gets RemoveFolder.
    dir_set: set[str] = set()
    for p in all_files:
        cur = p.relative_to(src_dir).parent
        while cur.as_posix() != ".":
            dir_set.add(cur.as_posix())
            cur = cur.parent
    all_dirs = sorted(dir_set, key=lambda s: (s.count("/"), s))
    for rel_dir in all_dirs:
        ensure_dir(rel_dir)

    comp_group = ET.SubElement(pkg, f"{{{WIX_NS}}}ComponentGroup", {"Id": "HFiles"})
    for fpath in all_files:
        rel_posix = fpath.relative_to(src_dir).as_posix()
        rel_parent = fpath.relative_to(src_dir).parent.as_posix()
        dir_key = "" if rel_parent == "." else rel_parent
        dir_id = dir_ids[dir_key]
        cid = make_id("C", rel_posix)
        fid = make_id("F", rel_posix)
        comp = ET.SubElement(
            comp_group,
            f"{{{WIX_NS}}}Component",
            {
                "Id": cid,
                "Directory": dir_id,
                "Guid": make_guid(f"file:{rel_posix}"),
            },
        )
        ET.SubElement(
            comp,
            f"{{{WIX_NS}}}RegistryValue",
            {
                "Root": "HKCU",
                "Key": r"Software\H\Toolchain\Files",
                "Name": cid,
                "Type": "integer",
                "Value": "1",
                "KeyPath": "yes",
            },
        )
        rel_win = rel_posix.replace("/", "\\")
        pfx = source_prefix.rstrip("/\\") if source_prefix else ""
        src_str = f"{pfx}\\{rel_win}" if pfx else rel_win
        ET.SubElement(comp, f"{{{WIX_NS}}}File", {"Id": fid, "Source": src_str})
        comp_ids.append(cid)
        file_count += 1

    # Add User PATH entry and uninstall folder cleanup in one dedicated component.
    path_cid = "C_HUserPathAndCleanup"
    path_comp = ET.SubElement(
        comp_group,
        f"{{{WIX_NS}}}Component",
        {
            "Id": path_cid,
            "Directory": "INSTALLFOLDER",
            "Guid": make_guid("env:user-path-and-cleanup"),
        },
    )
    ET.SubElement(
        path_comp,
        f"{{{WIX_NS}}}RegistryValue",
        {
            "Root": "HKCU",
            "Key": r"Software\H\Toolchain",
            "Name": "InstallPath",
            "Type": "string",
            "Value": "[INSTALLFOLDER]",
            "KeyPath": "yes",
        },
    )
    ET.SubElement(
        path_comp,
        f"{{{WIX_NS}}}Environment",
        {
            "Id": "HUserPath",
            "Name": "PATH",
            "Value": "[INSTALLFOLDER]bin",
            "Action": "set",
            "Part": "last",
            "System": "no",
            "Permanent": "no",
        },
    )
    # Remove subdirectories deepest-first, then INSTALLFOLDER on uninstall.
    for rel_dir in reversed(all_dirs):
        ET.SubElement(
            path_comp,
            f"{{{WIX_NS}}}RemoveFolder",
            {
                "Id": make_id("R", rel_dir),
                "Directory": dir_ids[rel_dir],
                "On": "uninstall",
            },
        )
    ET.SubElement(
        path_comp,
        f"{{{WIX_NS}}}RemoveFolder",
        {
            "Id": "R_INSTALLFOLDER",
            "Directory": "INSTALLFOLDER",
            "On": "uninstall",
        },
    )
    comp_ids.append(path_cid)

    # Sanity-check every XML Id matches Windows Installer limits (<= 72 chars).
    id_rx = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
    seen_ids: set[str] = set()
    for elem in wix.iter():
        eid = elem.attrib.get("Id")
        if eid is None:
            continue
        if len(eid) > 72 or not id_rx.match(eid):
            raise ValueError(f"Invalid WiX Id {eid!r} on {elem.tag}")
        if elem.tag.endswith(("Component", "File", "Directory", "RemoveFolder", "Environment")):
            if eid in seen_ids:
                raise ValueError(f"Duplicate WiX Id {eid!r}")
            seen_ids.add(eid)

    feature = ET.SubElement(
        pkg,
        f"{{{WIX_NS}}}Feature",
        {
            "Id": "MainFeature",
            "Title": "H Toolchain",
            "Description": "Compiler (hlc), standard library, runtime libraries, and pure-H developer tools.",
            "Level": "1",
        },
    )
    ET.SubElement(feature, f"{{{WIX_NS}}}ComponentGroupRef", {"Id": "HFiles"})

    ET.indent(wix, space="  ")
    out_wxs.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(wix).write(out_wxs, encoding="utf-8", xml_declaration=True)
    return {"files": file_count, "dirs": len(all_dirs), "components": len(comp_ids)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate WiX v5 .wxs and LICENSE.rtf for H.")
    parser.add_argument("--src-dir", required=True, help="Extracted h-<version>-windows-x86_64 directory")
    parser.add_argument("--version", required=True, help="Release version (e.g. 0.5.6)")
    parser.add_argument("--out", required=True, help="Output .wxs path")
    parser.add_argument("--license-rtf", required=True, help="Output LICENSE.rtf path")
    parser.add_argument(
        "--source-prefix",
        default=None,
        help="Optional relative prefix for File/@Source entries (defaults to --src-dir)",
    )
    args = parser.parse_args()

    src_dir = pathlib.Path(args.src_dir)
    out_wxs = pathlib.Path(args.out)
    out_rtf = pathlib.Path(args.license_rtf)

    license_src = src_dir / "LICENSE"
    if not license_src.is_file():
        raise FileNotFoundError(f"LICENSE not found in {src_dir}")
    write_license_rtf(license_src, out_rtf)

    prefix = args.source_prefix if args.source_prefix is not None else args.src_dir
    stats = generate_wxs(src_dir, args.version, out_wxs, out_rtf, source_prefix=prefix)
    print(f"Generated {out_wxs} ({stats['files']} files, {stats['dirs']} dirs, {stats['components']} components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

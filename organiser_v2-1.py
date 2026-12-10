#!/usr/bin/env python3
"""Iteration 2: offline, static file organisation and dataset auditing.

Run only in the isolated analysis VM. No sample is executed or extracted.
Requires Python 3.8+ and existing system libmagic or the Linux file command.
Use a fresh extraction; keep report files outside the dataset.
"""
import argparse
import collections
import csv
import ctypes
import ctypes.util
import datetime
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import zipfile

VERSION = "2.1"
READ_LIMIT = 256 * 1024
CATEGORIES = {
    "IMAGES": ".jpg .jpeg .png .gif .bmp .webp .tiff .heic .ico .svg",
    "VIDEOS": ".mp4 .mkv .avi .mov .webm .wmv",
    "AUDIO": ".mp3 .wav .flac .aac .ogg .m4a",
    "PDF": ".pdf",
    "DOCUMENTS": ".doc .docx .odt .rtf",
    "SPREADSHEETS": ".xls .xlsx .csv .ods",
    "PRESENTATIONS": ".ppt .pptx .odp",
    "PLAINTEXT": ".txt .md .log",
    "CODE": ".py .js .html .css .c .cpp .java .sh .json .xml .axml .bat .cmd",
    "COMPILED_EXECUTABLES": ".exe .dll .elf .dex",
    "ARCHIVES": ".zip .rar .7z .tar .gz .apk .jar .bz2 .xz",
    "CONTAINERS": ".ole .msi",
    "FONTS": ".ttf .otf .woff .woff2",
    "OTHERS": "",
}
CATEGORY = {ext: cat for cat, exts in CATEGORIES.items() for ext in exts.split()}
TEXT_EXTS = set(CATEGORIES["PLAINTEXT"].split() + CATEGORIES["CODE"].split()
                + [".csv", ".svg"]) - {".axml"}
MIME = {
    "image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif",
    "image/bmp": ".bmp", "image/x-ms-bmp": ".bmp", "image/webp": ".webp",
    "image/tiff": ".tiff", "image/heic": ".heic", "image/heif": ".heic",
    "image/x-icon": ".ico", "image/vnd.microsoft.icon": ".ico",
    "image/svg+xml": ".svg",
    "video/mp4": ".mp4", "video/quicktime": ".mov", "video/x-msvideo": ".avi",
    "video/x-matroska": ".mkv", "video/webm": ".webm", "video/x-ms-wmv": ".wmv",
    "audio/mpeg": ".mp3", "audio/mp4": ".m4a", "audio/wav": ".wav",
    "audio/x-wav": ".wav", "audio/flac": ".flac", "audio/x-flac": ".flac",
    "audio/aac": ".aac", "audio/ogg": ".ogg", "application/ogg": ".ogg",
    "application/pdf": ".pdf", "application/rtf": ".rtf", "text/rtf": ".rtf",
    "application/msword": ".doc", "application/vnd.ms-excel": ".xls",
    "application/vnd.ms-powerpoint": ".ppt",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
    "application/vnd.oasis.opendocument.text": ".odt",
    "application/vnd.oasis.opendocument.spreadsheet": ".ods",
    "application/vnd.oasis.opendocument.presentation": ".odp",
    "application/x-msi": ".msi", "application/x-dosexec": ".exe",
    "application/x-msdownload": ".exe",
    "application/x-executable": ".elf", "application/x-pie-executable": ".elf",
    "application/x-sharedlib": ".elf", "application/x-dex": ".dex",
    "application/zip": ".zip", "application/x-7z-compressed": ".7z",
    "application/vnd.rar": ".rar", "application/x-rar": ".rar",
    "application/x-rar-compressed": ".rar", "application/x-tar": ".tar",
    "application/gzip": ".gz", "application/x-gzip": ".gz",
    "application/x-bzip2": ".bz2", "application/x-xz": ".xz",
    "application/java-archive": ".jar", "application/vnd.android.package-archive": ".apk",
    "application/xml": ".xml", "text/xml": ".xml", "application/json": ".json",
    "text/html": ".html", "text/x-python": ".py", "text/x-shellscript": ".sh",
    "application/x-shellscript": ".sh", "text/javascript": ".js",
    "application/javascript": ".js", "text/css": ".css", "text/csv": ".csv",
    "text/x-msdos-batch": ".bat", "application/x-msdos-batch": ".bat",
    "font/ttf": ".ttf", "font/otf": ".otf", "font/woff": ".woff", "font/woff2": ".woff2",
    "application/x-font-ttf": ".ttf", "application/x-font-otf": ".otf",
    "application/font-woff": ".woff", "application/x-font-woff": ".woff",

}

class Magic:
    """Two reusable libmagic handles, inspecting only the bounded byte buffer."""
    def __init__(self):
        name = ctypes.util.find_library("magic")
        if not name:
            raise RuntimeError("libmagic not found. Install the distribution's file/libmagic package first.")
        self.lib = ctypes.CDLL(name)
        for func, args, result in [
            ("magic_open", [ctypes.c_int], ctypes.c_void_p),
            ("magic_load", [ctypes.c_void_p, ctypes.c_char_p], ctypes.c_int),
            ("magic_buffer", [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t], ctypes.c_char_p),
            ("magic_error", [ctypes.c_void_p], ctypes.c_char_p),
            ("magic_close", [ctypes.c_void_p], None),
            ("magic_version", [], ctypes.c_int),
        ]:
            f = getattr(self.lib, func)
            f.argtypes = args
            f.restype = result
        self.cookies = []
        try:
            # MAGIC_NONE, MAGIC_MIME_TYPE; never enable decompression.
            for flags in (0, 0x10):
                cookie = self.lib.magic_open(flags)
                if not cookie:
                    raise RuntimeError("magic_open failed")
                self.cookies.append(cookie)
                if self.lib.magic_load(cookie, None) != 0:
                    raise RuntimeError(str(self.lib.magic_error(cookie)))
        except Exception:
            self.close()
            raise

    def identify(self, data):
        buf = ctypes.create_string_buffer(data)
        result = []
        for cookie in self.cookies:
            value = self.lib.magic_buffer(cookie, buf, len(data))
            if value is None:
                raise RuntimeError(str(self.lib.magic_error(cookie)))
            result.append(value.decode("utf-8", errors="replace"))
        return tuple(result)

    def close(self):
        for cookie in self.cookies:
            self.lib.magic_close(cookie)
        self.cookies = []

class FileCommand:
    """Offline fallback using the already installed file command on a bounded buffer."""
    def __init__(self):
        if not shutil.which("file"):
            raise RuntimeError("Neither libmagic nor the file command is available.")
        result = subprocess.run(["file", "--version"], capture_output=True, text=True, timeout=5, check=True)
        self.version = result.stdout.splitlines()[0]

    def identify(self, data):
        results = []
        for args in (["file", "-b", "-"], ["file", "-b", "--mime-type", "-"]):
            result = subprocess.run(args, input=data, capture_output=True, timeout=15, check=True)
            results.append(result.stdout.decode("utf-8", errors="replace").strip())
        return tuple(results)

    def close(self):
        pass

def open_magic():
    try:
        magic = Magic()
        return magic, "libmagic", str(magic.lib.magic_version())
    except (RuntimeError, OSError, AttributeError) as exc:
        print(f"libmagic unavailable ({exc}); trying the installed file command.", file=sys.stderr)
        magic = FileCommand()
        return magic, "file_command", magic.version

def inside(path, parent):
    return path == parent or parent in path.parents

def inventory(root, excluded=()):
    """Snapshot regular files; report inaccessible dirs and non-regular entries."""
    files, issues = {}, []
    def error(e):
        issues.append({"path": str(e.filename), "issue": "enumeration_error", "detail": str(e)})
    for folder, dirs, names in os.walk(root, topdown=True, followlinks=False, onerror=error):
        base = Path(folder)
        dirs.sort()
        for name in dirs[:]:
            p = base / name
            if p in excluded:
                dirs.remove(name)
                continue
            if p.is_symlink():
                dirs.remove(name)
                issues.append({"path": str(p), "issue": "symlink_skipped", "detail": ""})
        for name in sorted(names):
            p = base / name
            if p in excluded:
                continue
            try:
                s = p.lstat()
                if not stat.S_ISREG(s.st_mode):
                    issues.append({"path": str(p), "issue": "non_regular_skipped", "detail": ""})
                    continue
                files[p.relative_to(root).as_posix()] = s
            except OSError as e:
                issues.append({"path": str(p), "issue": "stat_error", "detail": str(e)})
    return files, issues

def zip_audit(archive, files):
    """Compare ZIP directory metadata, not payloads or CRCs."""
    expected, issues = collections.defaultdict(list), []
    count = size = 0
    with zipfile.ZipFile(archive) as z:
        for item in z.infolist():
            if item.is_dir():
                continue
            count += 1
            size += item.file_size
            name = item.filename
            p = PurePosixPath(name)
            mode = (item.external_attr >> 16) & 0xffff
            if p.is_absolute() or ".." in p.parts or not p.parts or "\\" in name or stat.S_ISLNK(mode):
                issues.append({"path": name, "issue": "unsupported_archive_entry", "detail": "unsafe path or symlink"})
                continue
            expected[p.as_posix()].append(item.file_size)
    for name, sizes in sorted(expected.items()):
        if len(sizes) > 1:
            issues.append({"path": name, "issue": "duplicate_archive_path", "detail": str(len(sizes))})
        if name not in files:
            issues.append({"path": name, "issue": "missing_from_extraction", "detail": str(sizes)})
        elif files[name].st_size not in sizes:
            issues.append({"path": name, "issue": "size_mismatch",
                           "detail": f"ZIP={sizes}; extracted={files[name].st_size}"})
    for name in sorted(set(files) - set(expected)):
        issues.append({"path": name, "issue": "extra_extracted_file", "detail": str(files[name].st_size)})
    return count, size, issues

def zip_type(path):
    """Inspect member names and a bounded ODF MIME marker. No extraction."""
    if path.stat().st_size > 128 * 1024 * 1024:
        return ".zip"
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "AndroidManifest.xml" in names and ("classes.dex" in names or "resources.arsc" in names):
                return ".apk"
            if "META-INF/MANIFEST.MF" in names:
                return ".jar"
            if "[Content_Types].xml" in names:
                for prefix, ext in (("word/", ".docx"), ("xl/", ".xlsx"), ("ppt/", ".pptx")):
                    if any(n.startswith(prefix) for n in names):
                        return ext
            if "mimetype" in names:
                info = z.getinfo("mimetype")
                if info.file_size <= 128 and not info.flag_bits & 1:
                    with z.open(info) as f:
                        mime = f.read(129).decode("ascii", errors="replace")
                    if mime in MIME and MIME[mime] in {".odt", ".ods", ".odp"}:
                        return MIME[mime]
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError):
        pass
    return ".zip"

def text_type(head, mime, desc, current, complete):
    # Only use an encoding heuristic when libmagic recognises text.
    if not mime.startswith("text/"):
        return None, ""
    encoding = "utf-8"
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif head.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif "utf-16" in desc.lower():
        encoding = "utf-16-be" if "big-endian" in desc.lower() else "utf-16-le"
    elif "utf-32" in desc.lower():
        encoding = "utf-32-be" if "big-endian" in desc.lower() else "utf-32-le"
    try:
        text = head.decode(encoding, errors="strict" if complete else "ignore").lstrip("\ufeff")
    except UnicodeError:
        # Latin-1 is only a reversible byte interpretation, not proof of encoding.
        if b"\0" in head:
            return None, ""
        text = head.decode("latin-1")
        encoding = "extended-ASCII (exact encoding unspecified)"
    if "\0" in text:
        return None, ""
    stripped = text.lstrip()
    # Do not parse XML or resolve XML entities / external resources.
    if re.match(r"<(?:[\w.-]+:)?svg(?=[\s/>])", stripped, re.I):
        return ".svg", "text_pattern"
    if re.match(r"<(?:!doctype\s+html|html)(?=[\s/>])", stripped, re.I):
        return ".html", "text_pattern"
    if stripped.startswith("<?xml"):
        return ".xml", "text_pattern"
    # Declaration-less XML: require a matching close or self-closing root.
    # This is a heuristic, not XML validation.
    m = re.match(r"<([A-Za-z_][\w.:-]*)(?:\s[^<>]*?)?\s*(/?)>", stripped)
    if m and (m.group(2) or re.search(r"</" + re.escape(m.group(1)) + r"\s*>", stripped)):
        # Common HTML fragments should not automatically become XML.
        if m.group(1).lower() in {"html","head","body","div","span","p","script","table","a","br"}:
            return ".html", "text_pattern"
        return ".xml", "xml_root_heuristic"
    if stripped.startswith(("{", "[")) and complete:
        try:
            json.loads(stripped)
            return ".json", "text_pattern"
        except (ValueError, RecursionError):
            pass
    if stripped.startswith("#!"):
        first = stripped.splitlines()[0].lower()
        if "python" in first:
            return ".py", "text_pattern"
        if re.search(r"\b(?:ba|da|z|k|fi)?sh\b", first):
            return ".sh", "text_pattern"
    if current in TEXT_EXTS and current not in {".xml", ".svg", ".html", ".json"}:
        return current, "text_extension_hint"
    return ".txt", "libmagic_text: " + encoding

def detect(path, size, magic):
    with path.open("rb") as f:
        head = f.read(READ_LIMIT)
    if size == 0:
        return "", "inode/x-empty", "empty", "empty", ""
    desc, mime = magic.identify(head)
    low = desc.lower()
    # Android ResXMLTree header: type 0x0003, header size 8, total chunk size.
    if len(head) >= 8:
        kind, header_size, total = struct.unpack_from("<HHI", head)
        if kind == 3 and header_size == 8 and 8 < total <= size and total % 4 == 0:
            return ".axml", mime, desc, "android_xml_header", ""
    if "android binary xml" in low or "android binary xml" in mime:
        return ".axml", mime, desc, "libmagic_description", ""
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        ext = zip_type(path)
        if ext == ".zip" and MIME.get(mime) in {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".apk", ".jar"}:
            ext = MIME[mime]
        return ext, mime, desc, "zip_container", ""
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        ext = MIME.get(mime)
        if ext not in {".doc", ".xls", ".ppt", ".msi"}:
            ext = ".msi" if "msi installer" in low else ".ole"
        return ext, mime, desc, "ole_container", ""
    # PE DLL vs EXE, with verified PE header when it lies within the read limit.
    if head.startswith(b"MZ") and len(head) >= 64:
        off = struct.unpack_from("<I", head, 60)[0]
        if off + 24 <= len(head) and head[off:off+4] == b"PE\0\0":
            flags = struct.unpack_from("<H", head, off+22)[0]
            return (".dll" if flags & 0x2000 else ".exe"), mime, desc, "pe_header", ""
    if head.startswith(b"\x7fELF"):
        return ".elf", mime, desc, "elf_signature", ""
    if head.startswith(b"dex\n") and len(head) >= 8 and head[4:7].isdigit() and head[7] == 0:
        return ".dex", mime, desc, "dex_signature", ""
    # Strong byte-prefix fallbacks preserve recognition of some truncated files.
    # A signature indicates format, not structural validity.
    for signature, ext in (
        (b"\xff\xd8\xff", ".jpg"), (b"\x89PNG\r\n\x1a\n", ".png"),
        (b"GIF87a", ".gif"), (b"GIF89a", ".gif"),
        (b"II*\x00", ".tiff"), (b"MM\x00*", ".tiff"),
        (b"%PDF-", ".pdf"), (b"{\\rtf", ".rtf"),
        (b"Rar!\x1a\x07", ".rar"), (b"7z\xbc\xaf\x27\x1c", ".7z"),
        (b"\x1f\x8b", ".gz"), (b"fLaC", ".flac"), (b"OggS", ".ogg"),
        (b"ID3", ".mp3"),
    ):
        if head.startswith(signature):
            return ext, mime, desc, "byte_signature", ""
    ext = MIME.get(mime)
    if ext:
        return ext, mime, desc, "libmagic_mime", ""
    if "pe32" in low or "ms-dos executable" in low:
        return (".dll" if "dll" in low else ".exe"), mime, desc, "libmagic_description", ""
    if "xml" in low and ("document" in low or "text" in low):
        return ".xml", mime, desc, "libmagic_description", ""
    ext, method = text_type(head, mime, desc, path.suffix.lower(), size <= len(head))
    if ext:
        return ext, mime, desc, method, ""
    return "", mime, desc, "unidentified", ""

def new_name(path, ext):
    if not ext.startswith("."):
        return path.name
    old = path.suffix.lower()
    if old == ext or (old == ".jpeg" and ext == ".jpg"):
        return path.name
    return path.stem + ext if old in CATEGORY else path.name + ext

def timestamp(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")

def birthtime(path, st):
    birth = getattr(st, "st_birthtime", None)
    if birth is not None:
        return timestamp(birth)
    try:
        result = subprocess.run(["stat", "-c", "%W", "--", str(path)], capture_output=True,
                                text=True, timeout=5)
        if result.returncode == 0 and int(result.stdout) > 0:
            return timestamp(int(result.stdout))
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return ""

def csv_out(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8", errors="backslashreplace") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

# IANA-inspired mapping by detected format, not by the research folder alone.
# The same format can have more than one MIME registration; canonical choices
# are documented here to keep statistics reproducible across libmagic versions.
IANA_TYPES = {"application", "audio", "font", "haptics", "image", "message",
              "model", "multipart", "text", "video"}
IANA_BY_CATEGORY = {
    "IMAGES": "image", "VIDEOS": "video", "AUDIO": "audio",
    "PDF": "application", "DOCUMENTS": "application",
    "SPREADSHEETS": "application", "PRESENTATIONS": "application",
    "PLAINTEXT": "text", "CODE": "text", "COMPILED_EXECUTABLES": "application",
    "ARCHIVES": "application", "CONTAINERS": "application", "FONTS": "font",
}
IANA_OVERRIDES = {".csv": "text", ".xml": "application", ".axml": "application",
                  ".json": "application"}

def iana_category(ext, mime, size):
    if size == 0:
        return "unclassified"
    if ext in CATEGORY:
        if ext == ".xml" and mime == "text/xml":
            return "text"
        if ext == ".ogg" and mime == "application/ogg":
            return "application"
        return IANA_OVERRIDES.get(ext, IANA_BY_CATEGORY.get(CATEGORY[ext], "unclassified"))
    # Known MIME top-level types without a supported extension can still
    # contribute to IANA statistics, but generic octet-stream is not evidence.
    if mime and mime not in {"application/octet-stream", "application/x-empty", "inode/x-empty"}:
        top = mime.split("/", 1)[0]
        if top in IANA_TYPES:
            return top
    return "unclassified"

SIZE_RANGES = [
    ("0 bytes", 0, 0),
    ("1 byte to below 1 KiB", 1, 1023),
    ("1 KiB to below 100 KiB", 1024, 102399),
    ("100 KiB to below 1 MiB", 102400, 1048575),
    ("1 MiB to below 10 MiB", 1048576, 10485759),
    ("10 MiB and above", 10485760, None),
]

STATS_FIELDS = ["file_count", "total_size_bytes", "total_size_mib", "percent_of_files",
                "organized_count"]

def statistics(rows, denominator):
    n = len(rows)
    size = sum(r["size_bytes"] for r in rows)
    return {"file_count": n, "total_size_bytes": size,
            "total_size_mib": f"{size / 2**20:.6f}",
            "percent_of_files": f"{100*n/denominator:.6f}" if denominator else "0",
            "organized_count": sum(r["status"] == "organized" for r in rows)}

def aggregate(report, rows, key, label, with_iana=False):
    groups = collections.defaultdict(list)
    for row in rows:
        value = row[key] or "OTHERS"
        groups[value].append(row)
    result = []
    for value, group in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0])):
        entry = {label: value, **statistics(group, len(rows))}
        if with_iana:
            entry["iana_category"] = " / ".join(sorted({r["iana_category"] for r in group}))
        result.append(entry)
    total = {label: "TOTAL", **statistics(rows, len(rows))}
    if with_iana:
        total["iana_category"] = ""
    result.append(total)
    csv_out(report, [label] + (["iana_category"] if with_iana else []) + STATS_FIELDS, result)

def size_summary(report, rows):
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row["category"]].append(row)
    result = []
    # DATASET rows give the complete distribution. CATEGORY rows are separate
    # drill-downs; percentages use the count of that individual category.
    for scope, category, group in [("DATASET", "ALL", rows)] + [
        ("CATEGORY", cat, group) for cat, group in sorted(groups.items())
    ]:
        for label, minimum, maximum in SIZE_RANGES:
            selected = [r for r in group if minimum <= r["size_bytes"] and
                        (maximum is None or r["size_bytes"] <= maximum)]
            result.append({"scope": scope, "category": category, "size_range": label,
                           "min_bytes": minimum, "max_bytes": "" if maximum is None else maximum,
                           **statistics(selected, len(group))})
        result.append({"scope": scope, "category": category, "size_range": "TOTAL",
                       "min_bytes": "", "max_bytes": "", **statistics(group, len(group))})
    csv_out(report, ["scope", "category", "size_range", "min_bytes", "max_bytes"] + STATS_FIELDS, result)

def unique_destination(folder, name, source):
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise OSError(f"Unsafe category directory: {folder}")
    folder.mkdir(parents=True, exist_ok=True)
    candidate = folder / name
    if candidate == source:
        return candidate
    counter = 0
    # lexists detects even broken symlinks.
    while os.path.lexists(candidate):
        counter += 1
        p = Path(name)
        candidate = folder / f"{p.stem}_{counter}{p.suffix}"
    return candidate

FIELDS = ["original_name", "detected_type", "category", "size_bytes",
          "created", "modified", "destination"]
AUDIT_FIELDS = ["stage", "severity", "path", "issue", "detail", "mime_type",
                "file_description", "detection_method"]

def issue_row(stage, issue, severity="error"):
    return {"stage": stage, "severity": severity, "path": issue.get("path", ""),
            "issue": issue.get("issue", ""), "detail": issue.get("detail", ""),
            "mime_type": issue.get("mime_type", ""),
            "file_description": issue.get("file_description", ""),
            "detection_method": issue.get("detection_method", "")}

def append_audit(path, rows, row):
    with path.open("a", newline="", encoding="utf-8", errors="backslashreplace") as f:
        csv.DictWriter(f, fieldnames=AUDIT_FIELDS).writerow(row)
    rows.append(row)

def save_summary(path, data):
    # Atomic replacement: keep the pre-run summary if a later write fails.
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)

def run(args):
    source = args.input.expanduser().resolve()
    output = args.output.expanduser().resolve() if args.output else source
    reports = (args.csv_dir.expanduser().resolve() if args.csv_dir else
               source.parent / (source.name + "_reports_v2_1"))
    if not source.is_dir():
        raise ValueError(f"Source directory missing: {source}")
    if inside(reports, source) or inside(reports, output) or inside(source, reports) or inside(output, reports):
        raise ValueError("Report directory must be separate from source and output.")
    if output != source and (inside(output, source) or inside(source, output)):
        raise ValueError("Use in-place output or a separate, non-nested output folder.")
    if output != source and output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Separate output must be empty or not yet exist.")
    if reports.exists() and (not reports.is_dir() or any(reports.iterdir())):
        raise ValueError("Reports folder must be empty or not yet exist; do not overwrite an earlier run.")
    archive = args.archive.expanduser().resolve() if args.archive else None
    if archive and (inside(archive, source) or inside(archive, output)):
        raise ValueError("Keep the original ZIP outside the source/output directories.")
    magic, backend, magic_version = open_magic()
    try:
        files, issues = inventory(source)
        pre_count = len(files)
        pre_size = sum(s.st_size for s in files.values())
        archive_count = archive_size = None
        archive_issues = []
        if archive:
            try:
                archive_count, archive_size, archive_issues = zip_audit(archive, files)
            except (OSError, ValueError, zipfile.BadZipFile) as exc:
                archive_issues.append({"path": str(archive), "issue": "archive_read_error", "detail": str(exc)})
        if not files:
            issues.append({"path": str(source), "issue": "no_regular_files", "detail": "No files to organise"})
        reports.mkdir(parents=True, exist_ok=True)
        audit_rows = [issue_row("extraction", item) for item in archive_issues]
        audit_rows.extend(issue_row("enumeration", item) for item in issues)
        csv_out(reports / "audit_issues.csv", AUDIT_FIELDS, audit_rows)
        pre_summary = {
            "script_version": VERSION, "identification_backend": backend,
            "libmagic_version": magic_version, "sample_bytes_inspected_max": READ_LIMIT,
            "timestamp_timezone": "VM local time", "iana_mapping": "detected format and MIME; generic data unclassified",
            "source": str(source), "output": str(output), "archive": str(archive) if archive else None,
            "archive_entry_count": archive_count, "archive_uncompressed_size_bytes": archive_size,
            "input_file_count": pre_count, "input_size_bytes": pre_size,
            "archive_audit_issue_count": len(archive_issues), "enumeration_issue_count": len(issues),
            "missing_files": sum(x["issue"] == "missing_from_extraction" for x in archive_issues) if archive_count is not None else None,
            "archive_comparison": "path and size only; not CRC/content verification" if archive else "not performed",
            "run_status": "PRECHECK", "overall_audit_pass": False,
        }
        stop = not files or ((issues or archive_issues) and not args.allow_audit_issues)
        if args.audit_only or stop:
            pre_summary["run_status"] = "AUDIT_ONLY" if args.audit_only else "STOPPED_BEFORE_ORGANISATION"
            pre_summary["precheck_pass"] = not (issues or archive_issues)
            save_summary(reports / "run_summary.json", pre_summary)
            if stop:
                print("Stopped before moving files. See audit_issues.csv.", file=sys.stderr)
            print(f"Extracted files: {pre_count:,}; bytes: {pre_size:,}")
            if archive:
                print(f"ZIP entries: {archive_count}; uncompressed bytes: {archive_size}; issues: {len(archive_issues):,}")
            return 2 if issues or archive_issues else 0
        pre_summary["run_status"] = "IN_PROGRESS"
        save_summary(reports / "run_summary.json", pre_summary)
        output.mkdir(parents=True, exist_ok=True)
        rows = []
        # Flush after each row for recovery; a sudden interruption can still occur between move and log.
        with (reports / "file_report.csv").open("w", newline="", encoding="utf-8", errors="backslashreplace") as handle:
            writer = csv.DictWriter(handle, fieldnames=FIELDS, extrasaction="ignore")
            writer.writeheader()
            for i, (relative, st) in enumerate(files.items(), 1):
                path = source / relative
                row = dict.fromkeys(FIELDS, "")
                row.update(original_name=path.name, original_relative_path=relative,
                           detected_type="", category="OTHERS", iana_category="unclassified",
                           size_bytes=st.st_size, modified=timestamp(st.st_mtime), status="error")
                try:
                    current = path.lstat()
                    if not stat.S_ISREG(current.st_mode) or (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns):
                        raise OSError("File changed since pre-move inventory")
                    row["created"] = "" if args.no_birthtime else birthtime(path, st)
                    # A detection failure must not hide the file; keep it in place and log it.
                    ext, mime, desc, method, _ = detect(path, st.st_size, magic)
                    category = CATEGORY.get(ext, "OTHERS")
                    row.update(detected_type=ext, category=category,
                               iana_category=iana_category(ext, mime, st.st_size),
                               mime_type=mime, file_description=desc, detection_method=method)
                    if category == "OTHERS":
                        info = issue_row("classification", {"path": relative,
                            "issue": "empty_file" if st.st_size == 0 else "unidentified_type",
                            "detail": f"size_bytes={st.st_size}; category=OTHERS",
                            "mime_type": mime, "file_description": desc, "detection_method": method}, "info")
                        append_audit(reports / "audit_issues.csv", audit_rows, info)
                    destination = unique_destination(output / category, new_name(path, ext), path)
                    row["destination"] = str(destination)
                    if destination != path:
                        shutil.move(str(path), str(destination))
                    if destination.stat().st_size != st.st_size or not destination.is_file():
                        raise OSError("Destination size/type verification failed")
                    row["status"] = "organized"
                except Exception as exc:
                    row["error"] = f"{type(exc).__name__}: {exc}"
                    failed = issue_row("organisation", {"path": relative, "issue": "processing_error",
                        "detail": row["error"] + "; attempted destination=" + row["destination"],
                        "mime_type": row.get("mime_type", ""), "file_description": row.get("file_description", ""),
                        "detection_method": row.get("detection_method", "")})
                    append_audit(reports / "audit_issues.csv", audit_rows, failed)
                    row["destination"] = ""
                    print(f"ERROR: {relative!r}: {row['error']}", file=sys.stderr)
                writer.writerow(row)
                handle.flush()
                rows.append(row)
                if i % 1000 == 0 or i == pre_count:
                    print(f"Processed {i:,}/{pre_count:,}", flush=True)
        aggregate(reports / "file_type_summary.csv", rows, "detected_type", "file_type", with_iana=True)
        aggregate(reports / "category_summary.csv", rows, "category", "category", with_iana=True)
        aggregate(reports / "iana_summary.csv", rows, "iana_category", "iana_category")
        size_summary(reports / "file_size_summary.csv", rows)
        actual, post_issues = inventory(output)
        actual_size = sum(s.st_size for s in actual.values())
        success = [r for r in rows if r["status"] == "organized"]
        expected_output = {Path(r["destination"]).relative_to(output).as_posix(): r["size_bytes"] for r in success}
        for name, size in expected_output.items():
            if name not in actual or actual[name].st_size != size:
                post_issues.append({"path": name, "issue": "destination_missing_or_size_mismatch", "detail": str(size)})
        for name in sorted(set(actual) - set(expected_output)):
            post_issues.append({"path": name, "issue": "unexpected_output_file", "detail": str(actual[name].st_size)})
        source_remaining = None
        if output != source:
            remaining, remaining_issues = inventory(source)
            source_remaining = len(remaining)
            post_issues.extend(remaining_issues)
            for name in remaining:
                post_issues.append({"path": name, "issue": "source_file_remaining", "detail": str(remaining[name].st_size)})
        for issue in post_issues:
            audit_rows.append(issue_row("verification", issue))
        csv_out(reports / "audit_issues.csv", AUDIT_FIELDS, audit_rows)
        reconciled = (len(rows) == pre_count == len(success) == len(actual)
                      and sum(r["size_bytes"] for r in rows) == pre_size == actual_size
                      and not issues and not post_issues)
        audit_pass = reconciled and (not archive or (not archive_issues and
                                                    archive_count == pre_count and archive_size == pre_size))
        summary = {
            **pre_summary,
            "run_status": "COMPLETED" if audit_pass else "COMPLETED_WITH_ISSUES",
            "report_file_count": len(rows), "report_size_bytes": sum(r["size_bytes"] for r in rows),
            "organized_file_count": len(success), "error_count": len(rows)-len(success),
            "others_count": sum(r["category"] == "OTHERS" for r in rows),
            "empty_file_count": sum(r["size_bytes"] == 0 for r in rows),
            "unidentified_nonempty_count": sum(r["category"] == "OTHERS" and r["size_bytes"] > 0
                                               and r["status"] == "organized" for r in rows),
            "output_file_count": len(actual), "output_size_bytes": actual_size,
            "source_files_remaining_if_separate_output": source_remaining,
            "post_organisation_issue_count": len(post_issues),
            "audit_error_count": sum(r["severity"] == "error" for r in audit_rows),
            "audit_info_count": sum(r["severity"] == "info" for r in audit_rows),
            "organisation_reconciled": reconciled,
            "overall_audit_pass": audit_pass,
        }
        save_summary(reports / "run_summary.json", summary)
        print(json.dumps(summary, indent=2))
        print(f"Reports: {reports}")
        return 0 if audit_pass else 2
    finally:
        magic.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-i", "--input", type=Path, required=True, help="fresh extracted dataset directory")
    parser.add_argument("-o", "--output", type=Path, help="separate empty destination; omit to organize in place")
    parser.add_argument("-c", "--csv-dir", type=Path, help="fresh report directory outside dataset")
    parser.add_argument("-z", "--archive", type=Path, help="original ZIP for pre-move path/count/size comparison")
    parser.add_argument("--audit-only", action="store_true", help="inventory and ZIP audit only; do not move files")
    parser.add_argument("--allow-audit-issues", action="store_true", help="proceed despite pre-move audit issues; overall audit remains failed")
    parser.add_argument("--no-birthtime", action="store_true", help="skip Linux stat birthtime subprocess for speed")
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())

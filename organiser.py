from pathlib import Path
import argparse
import csv
import json
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime

# Default folder containing the files we want to organize
DEFAULT_SOURCE_DIR = Path(__file__).parent / "mixedfiles"

FILE_CATEGORIES = {
    "IMAGES": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff", ".heic"},
    "SVG": {".svg"},
    "VIDEOS": {".mp4", ".mkv", ".avi", ".mov", ".webm", ".wmv"},
    "AUDIO": {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a"},
    "PDF": {".pdf"},
    "DOCUMENTS": {".doc", ".docx", ".odt", ".rtf"},
    "SPREADSHEETS": {".xls", ".xlsx", ".csv", ".ods"},
    "PRESENTATIONS": {".ppt", ".pptx", ".odp"},
    "PLAINTEXT": {".txt", ".md", ".log"},
    "CODE": {".py", ".js", ".html", ".css", ".c", ".cpp", ".java", ".sh", ".json", ".xml"},
    "EXE": {".exe", ".msi", ".bat", ".cmd"},
    "ARCHIVES": {".zip", ".rar", ".7z", ".tar", ".gz"},
}

# Every extension we know about (used to decide if a file's current extension is "real")
KNOWN_EXTENSIONS = set().union(*FILE_CATEGORIES.values())

# Text-based types can't be told apart by magic bytes alone, so if the file is
# plain text AND already has one of these extensions, we trust the extension.
TEXT_EXTENSIONS = (
    FILE_CATEGORIES["PLAINTEXT"] | FILE_CATEGORIES["CODE"] | {".csv", ".svg"}
)


def get_category(extension):
    for category, extensions in FILE_CATEGORIES.items():
        if extension in extensions:
            return category
    return "OTHER"


def utf16(text):
    """Stream names inside old MS Office (OLE) files are stored as UTF-16."""
    return text.encode("utf-16-le")


def detect_zip_based(path):
    """docx/xlsx/pptx/odt/ods/odp are all ZIP files - look inside."""
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if "mimetype" in names:
                mime = z.read("mimetype").decode(errors="ignore")
                if "opendocument.text" in mime:
                    return ".odt"
                if "opendocument.spreadsheet" in mime:
                    return ".ods"
                if "opendocument.presentation" in mime:
                    return ".odp"
            if any(n.startswith("word/") for n in names):
                return ".docx"
            if any(n.startswith("xl/") for n in names):
                return ".xlsx"
            if any(n.startswith("ppt/") for n in names):
                return ".pptx"
    except zipfile.BadZipFile:
        pass
    return ".zip"


def detect_ole(path):
    """Legacy .doc/.xls/.ppt (and .msi) share one container format."""
    if path.stat().st_size > 20 * 1024 * 1024:
        return None
    data = path.read_bytes()
    if utf16("WordDocument") in data:
        return ".doc"
    if utf16("Workbook") in data or utf16("Book") in data:
        return ".xls"
    if utf16("PowerPoint Document") in data:
        return ".ppt"
    return None


def detect_text(head, current_ext):
    """Decide what kind of text file this is."""
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = head[:-3].decode("utf-8")  # may have cut a character in half
        except UnicodeDecodeError:
            return None  # not text -> unknown binary

    if "\x00" in text:
        return None

    if current_ext in TEXT_EXTENSIONS:
        return current_ext

    stripped = text.lstrip().lower()

    if "<svg" in stripped[:2000]:
        return ".svg"
    if stripped.startswith("<?xml"):
        return ".xml"
    if stripped.startswith("<!doctype html") or stripped.startswith("<html"):
        return ".html"
    if stripped.startswith(("{", "[")):
        try:
            json.loads(text)
            return ".json"
        except ValueError:
            pass  # might be truncated by the 4 KB read - still probably JSON-ish
    if text.startswith("#!"):
        first_line = text.splitlines()[0]
        return ".py" if "python" in first_line else ".sh"
    return ".txt"


def detect_extension(path):
    """
    Look at the actual bytes of the file and return the correct extension
    (like '.png'), or None if we can't tell.
    """
    with open(path, "rb") as f:
        head = f.read(4096)

    if not head:
        return None

    # ---------- Images ----------
    if head.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return ".tiff"
    if head.startswith(b"BM") and len(head) > 14:
        return ".bmp"

    # ---------- RIFF container (webp / wav / avi) ----------
    if head[:4] == b"RIFF":
        kind = head[8:12]
        if kind == b"WEBP":
            return ".webp"
        if kind == b"WAVE":
            return ".wav"
        if kind == b"AVI ":
            return ".avi"

    # ---------- ISO base media (mp4 / mov / m4a / heic) ----------
    if head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"):
            return ".heic"
        if brand == b"qt  ":
            return ".mov"
        if brand in (b"M4A ", b"M4B "):
            return ".m4a"
        return ".mp4"

    # ---------- Other video ----------
    if head.startswith(b"\x1a\x45\xdf\xa3"):  # Matroska / WebM
        return ".webm" if b"webm" in head[:64] else ".mkv"
    if head.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"):
        return ".wmv"

    # ---------- Audio ----------
    if head.startswith(b"fLaC"):
        return ".flac"
    if head.startswith(b"OggS"):
        return ".ogg"
    if head.startswith(b"ID3"):
        return ".mp3"
    if len(head) > 2 and head[0] == 0xFF and (head[1] & 0xF6) == 0xF0:
        return ".aac"  # ADTS frame
    if len(head) > 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0:
        return ".mp3"  # MPEG audio frame sync

    # ---------- Documents ----------
    if head.startswith(b"%PDF"):
        return ".pdf"
    if head.startswith(b"{\\rtf"):
        return ".rtf"
    if head.startswith(b"PK\x03\x04"):
        return detect_zip_based(path)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return detect_ole(path)

    # ---------- Executables / archives ----------
    if head.startswith(b"MZ"):
        return ".exe"
    if head.startswith(b"Rar!\x1a\x07"):
        return ".rar"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return ".7z"
    if head.startswith(b"\x1f\x8b"):
        return ".gz"
    if head[257:262] == b"ustar":
        return ".tar"

    # ---------- Last resort: is it text? ----------
    return detect_text(head, path.suffix.lower())


def build_new_name(file, detected_ext):
    """
    Return the filename with the correct extension.
    - no extension / unknown extension -> append the detected one
    - wrong known extension (e.g. .jpg that is really a PNG) -> replace it
    - correct extension -> leave as is
    """
    current_ext = file.suffix.lower()

    if get_category(current_ext) == get_category(detected_ext) and \
            get_category(detected_ext) != "OTHER":
        return file.name  # extension already matches the real type

    if current_ext in KNOWN_EXTENSIONS:
        return file.stem + detected_ext  # wrong extension -> replace

    return file.name + detected_ext  # missing/meaningless extension -> append


def get_created_time(path, st):
    """
    Return the creation (birth) time as a timestamp, or None if the
    system doesn't record it.
    - Windows / macOS: Python exposes it directly.
    - Linux: Python doesn't expose it, so ask the `stat` command, which
      reads the birth time on filesystems that store it (ext4, btrfs, xfs...).
    NOTE: on Linux st_ctime is NOT creation time (it's the last metadata
    change), so we never use it as a fallback there.
    """
    birth = getattr(st, "st_birthtime", None)
    if birth:
        return birth

    if sys.platform.startswith("linux"):
        try:
            out = subprocess.run(
                ["stat", "-c", "%W", str(path)],
                capture_output=True, text=True, timeout=5,
            ).stdout.strip()
            if out.isdigit() and int(out) > 0:
                return int(out)
        except (OSError, subprocess.SubprocessError):
            pass
        return None

    if sys.platform == "win32":
        return st.st_ctime  # creation time on Windows

    return None


def format_time(timestamp):
    if timestamp is None:
        return ""
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")


def write_csv_report(rows, csv_dir):
    csv_dir = Path(csv_dir).expanduser().resolve()
    csv_dir.mkdir(parents=True, exist_ok=True)
    csv_path = csv_dir / "file_report.csv"

    fields = [
        "original_name", "detected_type", "category",
        "size_bytes", "created", "modified", "destination",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nCSV report written: {csv_path}")


def organize_files(source_dir, output_dir=None, csv_dir=None):
    """
    Sort the files in source_dir into category folders inside output_dir.
    If output_dir is None, the category folders are created inside source_dir.
    If csv_dir is given, a file_report.csv with dates is written there.
    """
    source_dir = Path(source_dir).expanduser().resolve()
    output_dir = source_dir if output_dir is None else Path(output_dir).expanduser().resolve()

    if not source_dir.is_dir():
        print(f"ERROR: input directory does not exist: {source_dir}")
        return

    print("Starting organizer...")
    print(f"Looking inside: {source_dir}")
    print(f"Sorting into:   {output_dir}")
    print()

    rows = []

    for file in source_dir.iterdir():

        if not file.is_file():
            continue

        # Read the dates BEFORE moving (a move across drives can reset them)
        st = file.stat()
        created = format_time(get_created_time(file, st))
        modified = format_time(st.st_mtime)

        # Detect the REAL type from the file's contents
        detected_ext = detect_extension(file)

        if detected_ext is None:
            category = "OTHER"
            new_name = file.name
        else:
            category = get_category(detected_ext)
            new_name = build_new_name(file, detected_ext)

            # Warn when the extension the file claims differs from reality
            claimed = file.suffix.lower()
            if claimed and get_category(claimed) != category:
                print(f"MISMATCH: {file.name} claims {claimed} "
                      f"but is really {detected_ext}")

        destination_folder = output_dir / category
        destination_folder.mkdir(parents=True, exist_ok=True)

        destination = destination_folder / new_name

        # Avoid overwriting an existing file
        if destination.exists():
            stem, suffix = Path(new_name).stem, Path(new_name).suffix
            counter = 1
            while True:
                candidate = destination_folder / f"{stem}_{counter}{suffix}"
                if not candidate.exists():
                    destination = candidate
                    break
                counter += 1

        shutil.move(file, destination)

        if destination.name != file.name:
            print(f"Moved: {file.name} -> {category}/{destination.name}")
        else:
            print(f"Moved: {file.name} -> {category}/")

        rows.append({
            "original_name": file.name,
            "detected_type": detected_ext or "",
            "category": category,
            "size_bytes": st.st_size,
            "created": created,
            "modified": modified,
            "destination": str(destination),
        })

    if csv_dir is not None:
        write_csv_report(rows, csv_dir)


def main():
    parser = argparse.ArgumentParser(
        description="Organize files into folders by their real type (detected from file contents)."
    )
    parser.add_argument(
        "-i", "--input",
        type=Path,
        default=DEFAULT_SOURCE_DIR,
        help=f"folder containing the files to organize (default: {DEFAULT_SOURCE_DIR})",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=None,
        help="folder where the category folders are created "
             "(default: same as the input folder)",
    )
    parser.add_argument(
        "-c", "--csv-dir",
        type=Path,
        default=None,
        help="folder where file_report.csv (names, types, sizes, created and "
             "modified dates) is written. If omitted, no CSV is created.",
    )
    args = parser.parse_args()

    organize_files(args.input, args.output, args.csv_dir)


if __name__ == "__main__":
    main()



#  Sort and also write the CSV report to ~/analysis/reports
#python3 organizer.py -i mixedfiles/zip1 -c ~/analysis/reports

#  Sort into a separate output folder and choose the CSV folder
#python3 organizer.py -i mixedfiles/zip1 -o ~/analysis/sorted -c ~/analysis/reports


#python3 organiser.py -i ~/analysis/mixedfiles/zip1
#or 
#python3 organiser.py -i mixedfiles/zip1
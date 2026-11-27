
from pathlib import Path
import shutil


# The folder containing the files we want to organize
SOURCE_DIR = Path(__file__).parent / "mixedfiles"


# Which extensions belong to which folder
FILE_CATEGORIES = {
    "IMAGES": {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".webp",
        ".tiff",
        ".heic",
    },

    "SVG": {
        ".svg",
    },

    "VIDEOS": {
        ".mp4",
        ".mkv",
        ".avi",
        ".mov",
        ".webm",
        ".wmv",
    },

    "AUDIO": {
        ".mp3",
        ".wav",
        ".flac",
        ".aac",
        ".ogg",
        ".m4a",
    },

    "PDF": {
        ".pdf",
    },

    "DOCUMENTS": {
        ".doc",
        ".docx",
        ".odt",
        ".rtf",
    },

    "SPREADSHEETS": {
        ".xls",
        ".xlsx",
        ".csv",
        ".ods",
    },

    "PRESENTATIONS": {
        ".ppt",
        ".pptx",
        ".odp",
    },

    "PLAINTEXT": {
        ".txt",
        ".md",
        ".log",
    },

    "CODE": {
        ".py",
        ".js",
        ".html",
        ".css",
        ".c",
        ".cpp",
        ".java",
        ".sh",
        ".json",
        ".xml",
    },

    "EXE": {
        ".exe",
        ".msi",
        ".bat",
        ".cmd",
    },

    "ARCHIVES": {
        ".zip",
        ".rar",
        ".7z",
        ".tar",
        ".gz",
    },
}


def get_category(extension):
    """
    Find which category an extension belongs to.
    """

    for category, extensions in FILE_CATEGORIES.items():

        if extension in extensions:
            return category

    return "OTHER"


def organize_files():

    # Check that mixedfiles exists
    if not SOURCE_DIR.exists():
        print("ERROR: mixedfiles directory does not exist.")
        return

    print("Starting organizer...")
    print(f"Looking inside: {SOURCE_DIR}")
    print()

    # Go through everything inside mixedfiles
    for file in SOURCE_DIR.iterdir():

        # Ignore directories
        if not file.is_file():
            continue

        # Get the file extension
        extension = file.suffix.lower()

        # Find the appropriate category
        category = get_category(extension)

        # Create the destination folder
        destination_folder = SOURCE_DIR / category
        destination_folder.mkdir(exist_ok=True)

        # Where the file will go
        destination = destination_folder / file.name

        # Avoid overwriting an existing file
        if destination.exists():

            counter = 1

            while True:

                new_name = (
                    f"{file.stem}_{counter}{file.suffix}"
                )

                new_destination = destination_folder / new_name

                if not new_destination.exists():
                    destination = new_destination
                    break

                counter += 1

        # Move the file
        shutil.move(file, destination)

        print(f"Moved: {file.name} -> {category}/")


if __name__ == "__main__":
    organize_files()
    print("hello hii")



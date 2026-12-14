"""Apply the tested AgentPaw header change to a matching upload.ps1 base.

The original upload.ps1 is not redistributed by this bundle. This patcher
accepts only the exact unmodified base observed in the source lab, allowing
LF/CRLF and UTF-8 BOM differences. It backs up the base before writing.
"""

import argparse
import hashlib
import shutil
from pathlib import Path


BASE_SHA256 = "5467470f50f17997630e504b5f77e9b0ebb58329c82482ac3bd6e41152573787"
PATCHED_SHA256 = "6c690cc2f0d480de66413b4845dd09d8d918cc766572fc46d93d0fcdf21a8776"
OLD_PARAMETER = "[System.Management.Automation.PSCredential]$Credential"
NEW_PARAMETER = OLD_PARAMETER + ",\n        [string]$AgentPaw"
HEADER = ("        if ($AgentPaw) {\n"
          "            $httpClient.DefaultRequestHeaders.Add('X-Request-ID', $AgentPaw)\n"
          "        }\n")
ANCHOR = "        $httpClient.Timeout = 18000000000"


def normalized_text(raw):
    text = raw.decode("utf-8-sig").replace("\r\n", "\n")
    if "\r" in text:
        raise ValueError("Mixed or unsupported line endings")
    return text


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def patch(path):
    raw = path.read_bytes()
    text = normalized_text(raw)
    current = digest(text)
    if current == PATCHED_SHA256:
        print("AgentPaw header already present; file unchanged")
        return
    if current != BASE_SHA256:
        raise ValueError("upload.ps1 does not match the tested base; review it before changing anything")
    if text.count(OLD_PARAMETER) != 1 or text.count(ANCHOR) != 1:
        raise ValueError("Expected parameter or HttpClient insertion point is missing")
    updated = text.replace(OLD_PARAMETER, NEW_PARAMETER, 1).replace(ANCHOR, HEADER + ANCHOR, 1)
    if digest(updated) != PATCHED_SHA256:
        raise ValueError("Patched script does not match the tested lab version")
    backup = path.with_name(path.name + ".before-agent-paw")
    if backup.exists():
        raise ValueError(f"Backup already exists: {backup}")
    shutil.copy2(path, backup)
    newline = "\r\n" if b"\r\n" in raw else "\n"
    encoded = updated.replace("\n", newline).encode("utf-8")
    if raw.startswith(b"\xef\xbb\xbf"):
        encoded = b"\xef\xbb\xbf" + encoded
    path.write_bytes(encoded)
    print(f"Applied AgentPaw header patch; original saved at {backup}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="Existing upload.ps1 on the CALDERA server")
    args = parser.parse_args()
    patch(args.path.expanduser().resolve())


if __name__ == "__main__":
    main()

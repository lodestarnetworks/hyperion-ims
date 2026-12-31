#!/usr/bin/env python3
"""Build a CycloneDX JSON inventory from one compiled Linux executable.

Reads embedded Go build information and direct ELF linkage without invoking the
subject. Inspect separately loaded libraries, codecs, helpers, packages and all
external services when assembling the deployment inventory.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import quote


def inventory(path, revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("use the full source commit identifier")
    path = path.resolve(strict=True)
    info = json.loads(subprocess.check_output(
        ["go", "version", "-m", "-json", str(path)], text=True))
    settings = {s["Key"]: s.get("Value", "") for s in info["Settings"]}
    if settings.get("vcs.revision", revision) != revision or settings.get("vcs.modified") == "true":
        raise ValueError("binary does not match the requested clean revision")
    if settings.get("GOOS") != "linux":
        raise ValueError("only Linux ELF artifacts are supported")
    dynamic = subprocess.check_output(["readelf", "-d", str(path)], text=True,
                                      env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    root = {
        "type": "application", "name": info["Path"].split("/")[-1],
        "bom-ref": "sha256:" + digest, "version": revision,
        "hashes": [{"alg": "SHA-256", "content": digest}],
        "properties": [
            {"name": "go:toolchain", "value": info["GoVersion"]},
            *({"name": "go:" + key, "value": settings[key]}
              for key in ("GOARCH", "GOOS", "CGO_ENABLED") if key in settings),
        ],
    }
    components = []
    for module in (info.get("Deps") or []):
        dep = module.get("Replace") or module
        if not dep.get("Version") or not dep.get("Sum"):
            raise ValueError("local or unchecked dependency requires separate evidence")
        purl = ("pkg:golang/" + quote(dep["Path"], safe="/") + "@" +
                quote(dep["Version"], safe=".-_"))
        components.append({"type": "library", "name": dep["Path"],
                           "bom-ref": purl, "purl": purl, "version": dep["Version"],
                           "properties": [{"name": "go:moduleSum", "value": dep["Sum"]}]})
    for library in sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic))):
        components.append({"type": "library", "name": library,
                           "bom-ref": "elf:" + library,
                           "description": "Direct ELF dependency. Resolve on the deployment host."})
    components.sort(key=lambda dep: dep["bom-ref"])
    refs = [dep["bom-ref"] for dep in components]
    if len(refs) != len(set(refs)):
        raise ValueError("ambiguous dependency references")
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": root}, "components": components,
            "dependencies": [{"ref": root["bom-ref"], "dependsOn": refs}]}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("executable", type=Path)
    cli.add_argument("revision")
    args = cli.parse_args()
    print(json.dumps(inventory(args.executable, args.revision), indent=2))

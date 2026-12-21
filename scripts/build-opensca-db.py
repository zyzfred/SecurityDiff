#!/usr/bin/env python3
"""Build a deliberately partial OpenSCA 3.0.12 catalog from local OSV ZIPs.

Python 3.10+ standard library only. No network calls, package resolution,
archive extraction or execution. See docs/catalog.md for provenance and limits.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from zipfile import BadZipFile, ZipFile


LANGUAGE = {"npm": "js", "PyPI": "python", "Maven": "java"}
BASE = "https://storage.googleapis.com/osv-vulnerabilities/"
GITHUB = "https://github.com/github/advisory-database"
REVIEWED = GITHUB + "/blob/main/advisories/github-reviewed/"
GHSA = re.compile(
    r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
)
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
PART = r"(?:0|[1-9][0-9]{0,8})"
NUMERIC = re.compile(PART + r"(?:\." + PART + r"){0,4}")
STABLE = re.compile(PART + r"(?:\." + PART + r"){2}")
NAMES = {
    "npm": re.compile(r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"),
    "PyPI": re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*"),
    "Maven": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*"),
}


def provenance(path, ecosystem):
    """Validate optional GCS response headers, retaining no raw HTTP headers."""
    size = path.stat().st_size
    if not 0 < size <= 512 * 1024**2:
        raise ValueError("archive size is outside supported bounds")
    sha = hashlib.sha256()
    md5 = hashlib.md5(
        usedforsecurity=False
    )  # GCS content checksum, not authentication.
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024**2), b""):
            sha.update(chunk)
            md5.update(chunk)
    source = {
        "ecosystem": ecosystem,
        "url": BASE + ecosystem + "/all.zip",
        "bytes": size,
        "sha256": sha.hexdigest(),
        "gcs_headers_checked": False,
    }
    headers = path.with_suffix(".headers")
    if headers.exists():
        if headers.stat().st_size > 65536:
            raise ValueError("oversized response headers")
        raw = headers.read_text(encoding="ascii")

        def field(name, pattern):
            matches = re.findall(
                r"^" + name + r":[ \t]*(" + pattern + r")[ \t]*$", raw, re.I | re.M
            )
            if len(matches) != 1:
                raise ValueError("missing or ambiguous " + name)
            return matches[0]

        digests = re.findall(
            r"^x-goog-hash:[^\n]*?md5=([A-Za-z0-9+/=]+)", raw, re.I | re.M
        )
        if (
            digests != [base64.b64encode(md5.digest()).decode()]
            or int(field("content-length", r"\d+")) != size
        ):
            raise ValueError("Google Storage archive checksum or length mismatch")
        stamp = parsedate_to_datetime(field("last-modified", r"[^\n]+"))
        source.update(
            gcs_headers_checked=True,
            generation=field("x-goog-generation", r"\d+"),
            last_modified=stamp.astimezone(timezone.utc).isoformat(),
        )
    return source


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z",
        value,
    ):
        return None
    try:
        # OSV sometimes emits nanoseconds. We need whole seconds only.
        return datetime.fromisoformat(value[:-1].split(".")[0] + "+00:00").isoformat()
    except ValueError:
        return None


def exact_versions(affected, ecosystem, stats):
    """A lower or inclusive upper bound is an affected point. Never widen it."""
    pattern = STABLE if ecosystem == "npm" else NUMERIC
    versions = affected.get("versions", [])
    if not isinstance(versions, list):
        return set()
    selected = {v for v in versions if isinstance(v, str) and pattern.fullmatch(v)}
    stats["listed_versions_excluded_or_repeated"] += len(versions) - len(selected)
    if ecosystem != "npm":
        return selected
    for interval in affected.get("ranges", []):
        events = interval.get("events", [])
        if (
            interval.get("type") != "SEMVER"
            or not isinstance(events, list)
            or len(events) not in (1, 2)
            or not all(isinstance(e, dict) for e in events)
            or set(events[0]) != {"introduced"}
        ):
            continue
        lo = events[0]["introduced"]
        if not isinstance(lo, str) or (lo != "0" and not STABLE.fullmatch(lo)):
            continue
        if len(events) == 2:
            if set(events[1]) not in ({"fixed"}, {"last_affected"}):
                continue
            end, hi = next(iter(events[1].items()))
            if not isinstance(hi, str) or not STABLE.fullmatch(hi):
                continue
            if lo != "0":
                left, right = (tuple(map(int, v.split("."))) for v in (lo, hi))
                if left > right or (left == right and end == "fixed"):
                    continue
            if end == "last_affected":
                selected.add(hi)
        if lo != "0":
            selected.add(lo)
    return selected


def fixed_points(advisory, ecosystem):
    # OpenSCA folds v prefixes, GA/Final suffixes and trailing zeros. Prefer
    # omission when an explicit version also names a fix in another range.
    blocked = defaultdict(set)
    for item in advisory.get("affected", []):
        package = item.get("package", {})
        if package.get("ecosystem") != ecosystem:
            continue
        for interval in item.get("ranges", []):
            if interval.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            for event in interval.get("events", []):
                raw = event.get("fixed", event.get("limit", ""))
                if not isinstance(raw, str):
                    continue
                point = re.sub(r"[-.](ga|final|release)$", "", raw.lower().lstrip("v"))
                if re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}", point):
                    normalized = ".".join(str(int(part)) for part in point.split("."))
                    blocked[package.get("name")].add(
                        re.sub(r"(?:\.0)+$", "", normalized)
                    )
    return blocked


def collect(path, ecosystem, groups):
    source = provenance(path, ecosystem)
    stats = Counter()
    latest = ""
    total = 0
    names = set()
    with ZipFile(path) as archive:
        if len(archive.filelist) > 500_000:
            raise ValueError("too many archive members")
        for member in archive.infolist():
            ident = member.filename.removesuffix(".json")
            if not member.filename.endswith(".json") or not GHSA.fullmatch(ident):
                continue
            total += member.file_size
            if (
                ident in names
                or member.file_size > 2 * 1024**2
                or total > 256 * 1024**2
            ):
                raise ValueError("duplicate or oversized GHSA input")
            names.add(ident)
            stats["ghsa_members"] += 1
            advisory = json.loads(archive.read(member))
            db = advisory.get("database_specific", {})
            modified = timestamp(advisory.get("modified"))
            reviewed = timestamp(db.get("github_reviewed_at"))
            if (
                advisory.get("id") != ident
                or "withdrawn" in advisory
                or not modified
                or not re.fullmatch(
                    r"1\.[0-9]+\.[0-9]+", advisory.get("schema_version", "")
                )
                or db.get("github_reviewed") is not True
                or not reviewed
                or (
                    "last_modified" in source
                    and max(modified, reviewed) > source["last_modified"]
                )
            ):
                stats["not_current_or_reviewed"] += 1
                continue
            if not isinstance(advisory.get("aliases", []), list):
                stats["invalid_aliases"] += 1
                continue
            aliases = {
                a
                for a in advisory.get("aliases", [])
                if isinstance(a, str) and CVE.fullmatch(a)
            }
            if len(aliases) > 1:
                stats["ambiguous_cve"] += 1
                continue
            cve = next(iter(aliases), "")
            latest = max(latest, modified)
            blocked = fixed_points(advisory, ecosystem)
            for item in advisory.get("affected", []):
                package = item.get("package", {})
                if package.get("ecosystem") != ecosystem:
                    continue
                url = item.get("database_specific", {}).get("source", "")
                expected = (
                    r"20[0-9]{2}/(?:0[1-9]|1[0-2])/" + ident + "/" + ident + r"\.json"
                )
                if not url.startswith(REVIEWED) or not re.fullmatch(
                    expected, url[len(REVIEWED) :]
                ):
                    stats["unverified_source"] += 1
                    continue
                name = package.get("name", "")
                if (
                    len(name) > 177
                    or ".." in name
                    or not NAMES[ecosystem].fullmatch(name)
                    or item.get("ecosystem_specific")
                ):
                    stats["unsupported_package_or_context"] += 1
                    continue
                versions = exact_versions(item, ecosystem, stats)
                if blocked.get(name):
                    conflicts = {
                        v
                        for v in versions
                        if re.sub(r"(?:\.0)+$", "", v) in blocked[name]
                    }
                    stats["excluded_fixed_equivalent_points"] += len(conflicts)
                    versions.difference_update(conflicts)
                if not versions:
                    stats["no_supported_exact_version"] += 1
                    continue
                vendor, _, product = name.rpartition(":")
                groups[ident][(LANGUAGE[ecosystem], vendor, product, cve, url)].update(
                    versions
                )
                stats["accepted_package_entries"] += 1
    if not stats["accepted_package_entries"]:
        raise ValueError("no usable reviewed advisories for " + ecosystem)
    source.update(latest_reviewed_modified=latest, counts=dict(stats))
    return source


def records(groups, stats):
    for ghsa, entries in sorted(groups.items()):
        # OpenSCA silently keeps only the first occurrence of each local ID.
        # Disambiguate multi-package rows only when a single canonical CVE can
        # be used by the report adapter. Do not publish invented advisory IDs.
        if len(entries) > 1 and (
            len({k[3:] for k in entries}) != 1 or not next(iter(entries))[3]
        ):
            stats["skipped_ambiguous_advisories"] += 1
            continue
        for (lang, vendor, product, cve, source), points in sorted(entries.items()):
            key = ghsa if len(entries) == 1 else f"{ghsa}/{lang}/{vendor}/{product}"
            # In OpenSCA 3.0.12 a failed {a,b} list check can fall through
            # into range comparison. Singleton closed intervals avoid widening.
            versions = "||".join(f"[{v},{v}]" for v in sorted(points))
            row = {
                "id": key,
                "name": ghsa,
                "language": lang,
                "product": product,
                "version": versions,
                "source": source,
                "license": "CC-BY-4.0",
            }
            if vendor:
                row["vendor"] = vendor
            if cve:
                row["cve_id"] = cve
            stats["rows"] += 1
            stats[lang + "_rows"] += 1
            stats["version_points"] += len(points)
            yield row
        stats["distinct_ghsa"] += 1


def build(inputs, output):
    groups = defaultdict(lambda: defaultdict(set))
    sources = [collect(path, eco, groups) for eco, path in inputs if path]
    if not sources or not groups:
        raise ValueError("at least one matching OSV archive is required")
    stats = Counter()
    manifest = output.with_suffix(".meta.json")
    if output.suffix != ".json" or not output.parent.is_dir():
        raise ValueError("choose an existing directory and a .json output")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        db = Path(tmp) / "db"
        with db.open("w", encoding="ascii", newline="\n") as f:
            f.write("[")
            for i, row in enumerate(records(groups, stats)):
                if i:
                    f.write(",\n")
                json.dump(row, f, separators=(",", ":"))
            f.write("]\n")
        if not stats["rows"] or db.stat().st_size > 64 * 1024**2:
            raise ValueError("empty or oversized output")
        metadata = {
            "format": "security-diff/opensca-ghsa-exact-v1",
            "opensca": "3.0.12",
            "attribution": "GitHub Advisory Database contributors, via OSV",
            "source": GITHUB,
            "license": "CC-BY-4.0",
            "license_url": "https://creativecommons.org/licenses/by/4.0/",
            "changes": "Reviewed and active GHSA subset. Selected numeric version points, grouped and mapped to OpenSCA. No full ranges or advisory text.",
            "scope": "Partial inventory for offline review only. No assurance of completeness or endorsement.",
            "sources": sources,
            "counts": dict(stats),
            "bytes": db.stat().st_size,
            "sha256": hashlib.sha256(db.read_bytes()).hexdigest(),
        }
        meta = Path(tmp) / "meta"
        meta.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="ascii"
        )
        for src, target in ((meta, manifest), (db, output)):
            src.chmod(0o600)
            os.replace(src, target)
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for ecosystem in LANGUAGE:
        parser.add_argument("--" + ecosystem.lower(), type=Path, metavar="ZIP")
    parser.add_argument("--output", "-o", required=True, type=Path, metavar="FILE.json")
    args = parser.parse_args()
    try:
        meta = build(
            [(key, getattr(args, key.lower())) for key in LANGUAGE], args.output
        )
    except (
        OSError,
        BadZipFile,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        RuntimeError,
    ) as exc:
        parser.error("could not convert local OSV input: " + str(exc))
    print(
        json.dumps(
            {"counts": meta["counts"], "bytes": meta["bytes"], "sha256": meta["sha256"]}
        )
    )


if __name__ == "__main__":
    main()

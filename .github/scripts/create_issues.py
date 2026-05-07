"""
OSV Scanner -> GitHub Issues
============================
Strategy:
  - One GitHub issue per vulnerable PACKAGE (not per CVE)
  - Deduplicates PYSEC/GHSA/CVE aliases of the same advisory
  - Picks the highest CVSS score across all advisories   -> severity label
  - Picks the highest STABLE fixed version via semver    -> recommended upgrade
  - Fixed versions extracted ONLY from matching ecosystem (no cross-ecosystem contamination)
  - Skips if an open issue for that package already exists
  - Includes ALL severities (LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN)
  - Full advisory list shown (no truncation)
  - Vulnerable dependency graph: shows which of this package's dependencies
    are also vulnerable, recursively (Option B), parsed from lock files
"""

import json
import os
import re
import tomllib
import requests
from collections import defaultdict
from packaging.version import Version, InvalidVersion

# ---- Config ------------------------------------------------------------------
GITHUB_TOKEN   = os.environ["GITHUB_TOKEN"]
REPO           = os.environ["REPO"]
CVSS_THRESHOLD = 0.0   # Include all severities

HEADERS = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept":        "application/vnd.github+json",
}

SOURCE_TO_ECOSYSTEM = {
    "requirements.txt":  "PyPI",
    "poetry.lock":       "PyPI",
    "package.json":      "npm",
    "package-lock.json": "npm",
    "yarn.lock":         "npm",
    "go.sum":            "Go",
    "go.mod":            "Go",
    "Cargo.lock":        "crates.io",
    "Gemfile.lock":      "RubyGems",
    "pom.xml":           "Maven",
}

# ---- Severity helpers --------------------------------------------------------
def cvss_to_label(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"

# ---- Semver helpers ----------------------------------------------------------
def safe_version(v: str):
    try:
        return Version(v)
    except (InvalidVersion, TypeError):
        return None

def is_stable(v: str) -> bool:
    parsed = safe_version(v)
    if parsed is None:
        return False
    return not parsed.is_prerelease and not parsed.is_devrelease

def max_stable_version(versions: list[str]) -> str:
    stable = [v for v in versions if v and v != "N/A" and is_stable(v)]
    pool   = stable if stable else [v for v in versions if v and v != "N/A"]
    valid  = [(safe_version(v), v) for v in pool]
    valid  = [(pv, raw) for pv, raw in valid if pv is not None]
    if not valid:
        return "N/A"
    return max(valid, key=lambda x: x[0])[1]

# ---- Lock file parsers -------------------------------------------------------

def parse_poetry_lock(path: str) -> dict[str, list[str]]:
    """
    Parse poetry.lock and return:
      { "package-name": ["dep-a", "dep-b", ...], ... }

    poetry.lock is TOML. Each [[package]] has an optional
    [package.dependencies] table whose keys are dependency names.
    """
    dep_graph: dict[str, list[str]] = {}
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        print(f"  poetry.lock not found at {path}")
        return dep_graph
    except Exception as e:
        print(f"  Failed to parse poetry.lock: {e}")
        return dep_graph

    for pkg in data.get("package", []):
        name = pkg.get("name", "").lower()
        deps = pkg.get("dependencies", {})
        # deps is a dict: { "Pillow": ">=8.0.0", "torch": "*", ... }
        # keys are dependency names
        dep_graph[name] = [d.lower() for d in deps.keys() if d.lower() != "python"]

    return dep_graph


def parse_package_lock(path: str) -> dict[str, list[str]]:
    """
    Parse package-lock.json (npm lockfile v2/v3) and return:
      { "package-name": ["dep-a", "dep-b", ...], ... }

    package-lock.json v2/v3 uses "packages" key where each entry has
    a "dependencies" or "requires" dict.
    Also handles v1 format which uses top-level "dependencies".
    """
    dep_graph: dict[str, list[str]] = {}
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"  package-lock.json not found at {path}")
        return dep_graph
    except Exception as e:
        print(f"  Failed to parse package-lock.json: {e}")
        return dep_graph

    lock_version = data.get("lockfileVersion", 1)

    if lock_version >= 2:
        # v2/v3: "packages" is a flat dict keyed by "node_modules/pkg-name"
        packages = data.get("packages", {})
        for pkg_path, pkg_info in packages.items():
            if not pkg_path:
                # "" is the root package entry
                continue
            # Extract name from path: "node_modules/foo" -> "foo"
            # Handles scoped: "node_modules/@scope/foo" -> "@scope/foo"
            name = re.sub(r"^.*node_modules/", "", pkg_path).lower()
            deps = {
                **pkg_info.get("dependencies", {}),
                **pkg_info.get("devDependencies", {}),
                **pkg_info.get("peerDependencies", {}),
            }
            dep_graph[name] = [d.lower() for d in deps.keys()]
    else:
        # v1: top-level "dependencies" dict, possibly nested
        def parse_v1_deps(deps_dict: dict, graph: dict):
            for pkg_name, pkg_info in deps_dict.items():
                name = pkg_name.lower()
                requires = pkg_info.get("requires", {})
                graph[name] = [d.lower() for d in requires.keys()]
                # Recurse into nested dependencies
                nested = pkg_info.get("dependencies", {})
                if nested:
                    parse_v1_deps(nested, graph)

        parse_v1_deps(data.get("dependencies", {}), dep_graph)

    return dep_graph


def find_lock_files() -> dict[str, str]:
    """
    Walk the current directory recursively to find lock files.
    Returns { "poetry.lock": "/path/to/poetry.lock", ... }
    """
    found = {}
    for root, dirs, files in os.walk("."):
        # Skip hidden dirs and node_modules
        dirs[:] = [d for d in dirs if not d.startswith(".") and d != "node_modules"]
        for filename in files:
            if filename in ("poetry.lock", "package-lock.json") and filename not in found:
                found[filename] = os.path.join(root, filename)
    return found


# ---- Dependency graph builder ------------------------------------------------

def build_vuln_dep_graph(
    pkg_name:       str,
    dep_graph:      dict[str, list[str]],
    vuln_packages:  set[str],
    vuln_info:      dict[str, dict],
    visited:        set[str] | None = None,
    depth:          int = 0,
    max_depth:      int = 10,
) -> list[str]:
    """
    Recursively walk dep_graph starting from pkg_name.
    Collect only dependencies that are in vuln_packages.
    Returns lines for a tree display:

    pkg-name==1.0.0  <- CRITICAL (CVSS 9.8)
    └── dep-a==2.0.0  <- HIGH (CVSS 7.5)
        └── dep-b==3.0.0  <- MEDIUM (CVSS 5.5)

    visited prevents infinite loops in circular dependency graphs.
    """
    if visited is None:
        visited = set()

    if depth > max_depth or pkg_name in visited:
        return []

    visited.add(pkg_name)
    lines = []
    direct_deps = dep_graph.get(pkg_name, [])

    # Filter to only vulnerable deps
    vuln_deps = [d for d in direct_deps if d in vuln_packages]

    for i, dep in enumerate(vuln_deps):
        is_last   = (i == len(vuln_deps) - 1)
        connector = "└──" if is_last else "├──"
        indent    = "    " * depth

        dep_info    = vuln_info.get(dep, {})
        dep_ver     = dep_info.get("current_version", "?")
        dep_cvss    = dep_info.get("max_cvss")
        dep_label   = cvss_to_label(dep_cvss)
        cvss_str    = f"CVSS {dep_cvss:.1f}" if dep_cvss is not None else "no score"

        lines.append(f"{indent}{connector} {dep}=={dep_ver}  <- {dep_label} ({cvss_str})")

        # Recurse
        child_indent  = "    " * (depth + 1)
        child_prefix  = "" if is_last else "|"
        child_lines   = build_vuln_dep_graph(
            pkg_name      = dep,
            dep_graph     = dep_graph,
            vuln_packages = vuln_packages,
            vuln_info     = vuln_info,
            visited       = visited.copy(),
            depth         = depth + 1,
            max_depth     = max_depth,
        )
        lines.extend(child_lines)

    return lines


def render_dep_graph_section(
    pkg_name:      str,
    current_ver:   str,
    max_cvss:      float | None,
    dep_graph:     dict[str, list[str]],
    vuln_packages: set[str],
    vuln_info:     dict[str, dict],
) -> str:
    """
    Build the markdown section for the vulnerable dependency graph.
    Returns empty string if no vulnerable deps found or no lock file available.
    """
    if not dep_graph:
        return ""

    label    = cvss_to_label(max_cvss)
    cvss_str = f"CVSS {max_cvss:.1f}" if max_cvss is not None else "no score"

    tree_lines = build_vuln_dep_graph(
        pkg_name      = pkg_name,
        dep_graph     = dep_graph,
        vuln_packages = vuln_packages,
        vuln_info     = vuln_info,
    )

    if not tree_lines:
        return (
            "## Vulnerable Dependency Graph\n\n"
            f"`{pkg_name}=={current_ver}` has no dependencies that are also vulnerable.\n\n"
        )

    tree_root = f"{pkg_name}=={current_ver}  (this package — {label}, {cvss_str})"
    tree_body = "\n".join(tree_lines)

    return (
        "## Vulnerable Dependency Graph\n\n"
        "Dependencies of this package that are also vulnerable (full recursive chain):\n\n"
        f"```\n"
        f"{tree_root}\n"
        f"{tree_body}\n"
        f"```\n\n"
        "> Only vulnerable dependencies are shown. Safe dependencies are omitted.\n\n"
    )

# ---- GitHub helpers ----------------------------------------------------------
def get_existing_issue_packages() -> set[str]:
    pkg_set = set()
    page    = 1
    while True:
        url = (
            f"https://api.github.com/repos/{REPO}/issues"
            f"?state=open&per_page=100&page={page}"
        )
        res = requests.get(url, headers=HEADERS)
        if res.status_code != 200:
            print("Error fetching issues:", res.text)
            break
        issues = res.json()
        if not issues:
            break
        for issue in issues:
            title = issue.get("title", "")
            m = re.match(r"^\[([^\]]+)\]", title)
            if m:
                pkg_set.add(m.group(1).lower())
        page += 1
    return pkg_set


def create_issue(title: str, body: str):
    url  = f"https://api.github.com/repos/{REPO}/issues"
    data = {"title": title, "body": body}
    res  = requests.post(url, headers=HEADERS, json=data)
    if res.status_code != 201:
        print(f"  Failed to create issue: {res.status_code} {res.text}")
    else:
        print(f"  Created: {title}")

# ---- OSV alias deduplication -------------------------------------------------
def canonical_id(vuln: dict) -> str:
    osv_id  = vuln.get("id", "")
    aliases = vuln.get("aliases", [])
    all_ids = [osv_id] + aliases
    for aid in all_ids:
        if aid.startswith("CVE-"):
            return aid
    for aid in all_ids:
        if aid.startswith("GHSA-"):
            return aid
    return osv_id

def all_ids_for_vuln(vuln: dict) -> list[str]:
    osv_id  = vuln.get("id", "")
    aliases = vuln.get("aliases", [])
    return list(dict.fromkeys([osv_id] + aliases))

# ---- Fixed version extraction ------------------------------------------------
def extract_fixed_versions(vuln: dict, ecosystem: str) -> list[str]:
    """
    Extract fixed versions ONLY from affected[] entries whose ecosystem
    matches the scanned package's ecosystem.
    Prevents cross-ecosystem version contamination (e.g. Android versions
    leaking into PyPI recommendations).
    """
    versions = []
    for affected in vuln.get("affected", []):
        affected_ecosystem = affected.get("package", {}).get("ecosystem", "")
        if affected_ecosystem != ecosystem:
            continue
        for r in affected.get("ranges", []):
            for event in r.get("events", []):
                if "fixed" in event:
                    versions.append(event["fixed"])
    return versions

# ---- CVSS extraction ---------------------------------------------------------
def extract_cvss(vuln: dict) -> float | None:
    severity_map = {"CRITICAL": 9.5, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 2.0}

    for sev in vuln.get("severity", []):
        score_str = sev.get("score", "")
        try:
            return float(score_str)
        except (ValueError, TypeError):
            pass
        m = re.search(r"(\d+\.\d+)$", score_str)
        if m:
            try:
                return float(m.group(1))
            except ValueError:
                pass

    db_sev = vuln.get("database_specific", {}).get("severity", "").upper()
    if db_sev in severity_map:
        return severity_map[db_sev]

    return None

# ---- Issue body builder ------------------------------------------------------
def build_issue_body(
    pkg_name:      str,
    current_ver:   str,
    fix_version:   str,
    max_cvss:      float | None,
    source:        str,
    advisories:    list[dict],
    dep_graph_md:  str = "",
) -> str:
    severity_label = cvss_to_label(max_cvss)
    total          = len(advisories)
    cvss_display   = f"{max_cvss:.1f}" if max_cvss is not None else "N/A"

    advisories_sorted = sorted(
        advisories,
        key=lambda a: a["cvss"] if a["cvss"] is not None else 0,
        reverse=True,
    )

    table_rows = ""
    for adv in advisories_sorted:
        primary_id = adv["ids"][0]
        cvss_str   = f"{adv['cvss']:.1f}" if adv["cvss"] is not None else "N/A"
        fixed_str  = adv["fixed"] or "N/A"
        aliases    = ", ".join(adv["ids"][1:]) if len(adv["ids"]) > 1 else "-"
        table_rows += f"| [{primary_id}]({adv['url']}) | {cvss_str} | {fixed_str} | {aliases} |\n"

    ref_lines = ""
    for adv in advisories_sorted:
        ref_lines += f"- {adv['url']}\n"

    if source == "requirements.txt":
        remediation = (
            f"```bash\n"
            f"# requirements.txt\n"
            f"{pkg_name}>={fix_version}\n\n"
            f"# pip\n"
            f'pip install "{pkg_name}>={fix_version}"\n'
            f"```"
        )
    elif source == "poetry.lock":
        remediation = (
            f"```bash\n"
            f"# pyproject.toml\n"
            f"poetry add {pkg_name}@^{fix_version}\n"
            f"poetry lock\n"
            f"poetry install\n"
            f"```"
        )
    elif source in ("package.json", "package-lock.json", "yarn.lock"):
        remediation = (
            f"```bash\n"
            f"# npm\n"
            f"npm install {pkg_name}@{fix_version}\n\n"
            f"# yarn\n"
            f"yarn add {pkg_name}@^{fix_version}\n"
            f"```"
        )
    else:
        remediation = f"Upgrade `{pkg_name}` to `>= {fix_version}`"

    body = (
        f"## Security Vulnerabilities in `{pkg_name}`\n\n"
        f"| Field | Value |\n"
        f"|-------|-------|\n"
        f"| **Package** | `{pkg_name}` |\n"
        f"| **Current Version** | `{current_ver}` |\n"
        f"| **Recommended Fix** | Upgrade to `{fix_version}` |\n"
        f"| **Highest Severity** | {severity_label} (CVSS {cvss_display}) |\n"
        f"| **Total Advisories** | {total} |\n"
        f"| **Source** | `{source}` |\n\n"
        f"---\n\n"
        f"## Advisories\n\n"
        f"| Advisory ID | CVSS | Fixed In | Aliases |\n"
        f"|-------------|------|----------|---------|\n"
        f"{table_rows}\n"
        f"> Aliases shown where PYSEC / GHSA / CVE refer to the same vulnerability.\n\n"
        f"---\n\n"
        f"## References\n\n"
        f"{ref_lines}\n"
        f"---\n\n"
        f"{dep_graph_md}"
        f"---\n\n"
        f"## Remediation\n\n"
        f"{remediation}\n\n"
        f"> Upgrading to `{fix_version}` resolves ALL {total} listed advisories.\n"
        f"> This issue was auto-generated by [OSV Scanner](https://google.github.io/osv-scanner/).\n"
        f"> It will be skipped on future scans once the package is upgraded and this issue is closed.\n"
    )
    return body

# ---- Main --------------------------------------------------------------------
def main():
    try:
        with open("osv-results.json") as f:
            data = json.load(f)
    except FileNotFoundError:
        print("osv-results.json not found - nothing to process.")
        return

    # ---- Parse lock files ------------------------------------------------
    lock_files = find_lock_files()
    print(f"Found lock files: {list(lock_files.keys())}")

    poetry_dep_graph  = parse_poetry_lock(lock_files["poetry.lock"])       if "poetry.lock"       in lock_files else {}
    npm_dep_graph     = parse_package_lock(lock_files["package-lock.json"]) if "package-lock.json" in lock_files else {}

    existing_packages = get_existing_issue_packages()
    print(f"Found {len(existing_packages)} packages with open issues - will skip these.")

    pkg_vulns: dict[tuple, dict] = defaultdict(lambda: {
        "current_version": "unknown",
        "advisories":      {},
    })

    for result in data.get("results", []):
        source_path = result.get("source", {}).get("path", "unknown")

        if "poetry.lock" in source_path:
            source = "poetry.lock"
        elif "package-lock.json" in source_path:
            source = "package-lock.json"
        elif "yarn.lock" in source_path:
            source = "yarn.lock"
        elif "package.json" in source_path:
            source = "package.json"
        elif "requirements.txt" in source_path:
            source = "requirements.txt"
        else:
            source = os.path.basename(source_path)

        ecosystem = SOURCE_TO_ECOSYSTEM.get(source, "")

        for pkg_entry in result.get("packages", []):
            pkg_info    = pkg_entry.get("package", {})
            pkg_name    = pkg_info.get("name", "").lower()
            current_ver = pkg_info.get("version", "unknown")

            key = (pkg_name, source)
            pkg_vulns[key]["current_version"] = current_ver

            for vuln in pkg_entry.get("vulnerabilities", []):
                cvss = extract_cvss(vuln)

                if cvss is not None and cvss < CVSS_THRESHOLD:
                    continue

                canon = canonical_id(vuln)

                if canon in pkg_vulns[key]["advisories"]:
                    continue

                fixed_versions = extract_fixed_versions(vuln, ecosystem)
                best_fixed     = max_stable_version(fixed_versions) if fixed_versions else "N/A"
                osv_id         = vuln.get("id", "")
                all_ids        = all_ids_for_vuln(vuln)

                pkg_vulns[key]["advisories"][canon] = {
                    "ids":     all_ids,
                    "cvss":    cvss,
                    "fixed":   best_fixed,
                    "url":     f"https://osv.dev/{osv_id}",
                    "summary": vuln.get("summary", ""),
                }

    # ---- Build vuln_info lookup for dep graph rendering -----------------
    # { pkg_name: { current_version, max_cvss } }
    vuln_info: dict[str, dict] = {}
    for (pkg_name, source), info in pkg_vulns.items():
        advisories = list(info["advisories"].values())
        if not advisories:
            continue
        max_cvss = max(
            (adv["cvss"] for adv in advisories if adv["cvss"] is not None),
            default=None,
        )
        vuln_info[pkg_name] = {
            "current_version": info["current_version"],
            "max_cvss":        max_cvss,
        }

    # Set of all vulnerable package names (for graph filtering)
    vuln_packages = set(vuln_info.keys())

    # ---- Create issues ---------------------------------------------------
    for (pkg_name, source), info in pkg_vulns.items():
        advisories = list(info["advisories"].values())

        if not advisories:
            continue

        if pkg_name.lower() in existing_packages:
            print(f"Skipping {pkg_name} - open issue already exists.")
            continue

        current_ver = info["current_version"]

        max_cvss = max(
            (adv["cvss"] for adv in advisories if adv["cvss"] is not None),
            default=None,
        )

        all_fixed   = [adv["fixed"] for adv in advisories if adv["fixed"] != "N/A"]
        fix_version = max_stable_version(all_fixed)

        severity_label = cvss_to_label(max_cvss)
        total          = len(advisories)
        cvss_display   = f"{max_cvss:.1f} {severity_label}" if max_cvss is not None else severity_label

        # Pick the right dep graph based on source
        if source in ("poetry.lock", "requirements.txt"):
            dep_graph = poetry_dep_graph
        elif source in ("package-lock.json", "package.json", "yarn.lock"):
            dep_graph = npm_dep_graph
        else:
            dep_graph = {}

        dep_graph_md = render_dep_graph_section(
            pkg_name      = pkg_name,
            current_ver   = current_ver,
            max_cvss      = max_cvss,
            dep_graph     = dep_graph,
            vuln_packages = vuln_packages,
            vuln_info     = vuln_info,
        )

        title = (
            f"[{pkg_name}] {total} {'vulnerability' if total == 1 else 'vulnerabilities'} found"
            f" - upgrade to {fix_version}"
            f" (max CVSS: {cvss_display})"
        )

        body = build_issue_body(
            pkg_name     = pkg_name,
            current_ver  = current_ver,
            fix_version  = fix_version,
            max_cvss     = max_cvss,
            source       = source,
            advisories   = advisories,
            dep_graph_md = dep_graph_md,
        )

        cvss_log = f"{max_cvss:.1f}" if max_cvss is not None else "N/A"
        print(f"\nCreating issue for [{pkg_name}] ({total} advisories, CVSS {cvss_log})...")
        create_issue(title, body)


if __name__ == "__main__":
    main()
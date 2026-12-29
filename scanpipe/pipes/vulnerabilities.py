# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
# Data generated with ScanCode.io is provided as-is without warranties.
# ScanCode is a trademark of nexB Inc.
#
# You may not use this software except in compliance with the License.
# You may obtain a copy of the License at: http://apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.
#
# Data Generated with ScanCode.io is provided on an "AS IS" BASIS, WITHOUT WARRANTIES
# OR CONDITIONS OF ANY KIND, either express or implied. No content created from
# ScanCode.io should be considered or used as legal advice. Consult an Attorney
# for any legal advice.
#
# ScanCode.io is a free software code scanning tool from nexB Inc. and others.
# Visit https://github.com/aboutcode-org/scancode.io for support and download.

import re
from collections import defaultdict
from itertools import chain
from urllib.parse import unquote

from scanpipe.pipes.vulnerablecode import get_lookup_purl

"""
Criteria and report of the ``check-vulnerabilities`` management command.

Most of the values of the report come from scanned files and from VulnerableCode: they
are escaped one by one, with ``escape_text``.
"""

# From the lowest to the highest priority
SSVC_DECISIONS = ["Track", "Track*", "Attend", "Act"]

SCORE_FIELDS = ["risk_score", "exploitability", "weighted_severity"]

DETAIL_LABELS = {
    "exploitability": "exploitability",
    "weighted_severity": "weighted severity",
    "ssvc_decision": "SSVC",
}

LOCATION_PARTS = 4


def get_identifiers(advisory):
    """Return the identifiers of the ``advisory``, starting with the main one."""
    # The inventories exported before v38 only have a vulnerability_id.
    main_identifier = (
        advisory.get("advisory_id")
        or advisory.get("advisory_uid")
        or advisory.get("vulnerability_id")
        or "unknown"
    )
    # Some are prefixed for the packages with many vulnerabilities: "linux/CVE-1".
    # The full value is kept, as expected by the ignored_vulnerabilities setting.
    short_identifier = main_identifier.split("/")[-1]
    return [short_identifier, main_identifier, *(advisory.get("aliases") or [])]


def get_cve_identifiers(identifiers):
    return {identifier for identifier in identifiers if identifier.startswith("CVE-")}


def group_advisories(advisories):
    """Return the ``advisories`` grouped by CVE."""
    groups = defaultdict(list)
    for advisory in advisories:
        identifiers = get_identifiers(advisory)
        cve_identifiers = get_cve_identifiers(identifiers)
        # An advisory covering several CVEs is not merged with the ones of each CVE:
        # its score must not replace a missing one.
        has_single_cve = len(cve_identifiers) == 1
        group_key = frozenset(cve_identifiers if has_single_cve else identifiers)
        groups[group_key].append(advisory)
    return groups


def merge_advisories(advisories):
    """Return a single vulnerability, with the highest scores and all the fixes."""
    identifiers = list(chain.from_iterable(map(get_identifiers, advisories)))
    cve_identifiers = get_cve_identifiers(identifiers)
    if len(cve_identifiers) == 1:
        identifiers = [*cve_identifiers, *identifiers]

    # The values are strings for the packages with many vulnerabilities.
    max_scores = {
        field_name: max(float(advisory.get(field_name) or 0) for advisory in advisories)
        for field_name in SCORE_FIELDS
    }
    # The key differs for the packages with many vulnerabilities.
    ssvc_decisions = {
        ssvc_tree.get("decision")
        for advisory in advisories
        for ssvc_tree in advisory.get("ssvc_trees")
        or advisory.get("related_ssvc_trees")
        or []
    }
    ssvc_decision = next(
        (value for value in reversed(SSVC_DECISIONS) if value in ssvc_decisions), ""
    )
    fixes = [advisory.get("fixed_by_packages") for advisory in advisories]
    # Debian uses the version 0 for a release that was never affected: not a fix.
    fixed_by_packages = [
        purl
        for purl in dict.fromkeys(chain.from_iterable(filter(None, fixes)))
        if not purl.split("?")[0].endswith("@0")
    ]

    return {
        "identifiers": list(dict.fromkeys(identifiers)),
        **max_scores,
        "ssvc_decision": ssvc_decision,
        "fixed_by_packages": fixed_by_packages,
        "has_unknown_fixes": not fixed_by_packages and None in fixes,
    }


def is_failing_vulnerability(
    vulnerability,
    min_scores=None,
    min_ssvc_decision=None,
    only_fixed=False,
    ignore_unscored=False,
):
    """Return True if the merged ``vulnerability`` matches all the criteria."""
    has_fix = vulnerability["fixed_by_packages"] or vulnerability["has_unknown_fixes"]
    if only_fixed and not has_fix:
        return False

    for field_name, min_score in (min_scores or {}).items():
        score = vulnerability[field_name]
        # VulnerableCode provides a 0 severity when there is no severity data.
        if not score and ignore_unscored:
            return False
        if score and score < min_score:
            return False

    if min_ssvc_decision:
        ssvc_decision = vulnerability["ssvc_decision"]
        if not ssvc_decision:
            return not ignore_unscored
        get_priority = SSVC_DECISIONS.index
        return get_priority(ssvc_decision) >= get_priority(min_ssvc_decision)

    return True


def check_project_vulnerabilities(project, excluded_package_types=(), **criteria):
    """Return the vulnerable packages, with their checked vulnerabilities."""
    packages = project.discoveredpackages.vulnerable_ordered(
        extra=["datafile_paths", "source_packages"]
    )
    dependencies = project.discovereddependencies.vulnerable_ordered(
        extra=["datafile_resource__path"]
    ).select_related("datafile_resource")
    # The first datafile is enough to locate a package: the Debian ones also have their
    # ".list" and ".md5sums" files.
    located_objects = chain(
        ((package, "".join(package.datafile_paths[:1])) for package in packages),
        ((dependency, dependency.datafile_path) for dependency in dependencies),
    )

    vulnerable_packages = {}
    for affected_object, location in located_objects:
        # The objects with the same lookup PURL have the same vulnerabilities, such as
        # the Debian packages built from the same source package.
        label = str(affected_object)
        if affected_object.package_url:
            label = get_lookup_purl(affected_object)

        vulnerable_package = vulnerable_packages.setdefault(
            label, {"locations": set(), "advisories": [], "failing_keys": set()}
        )
        advisories = affected_object.affected_by_vulnerabilities
        vulnerable_package["advisories"] += advisories
        if location:
            vulnerable_package["locations"].add(location)

        if affected_object.type in excluded_package_types:
            continue

        # Checked for each object on its own: the score of an imported one must not
        # replace the missing score of a scanned one.
        for group_key, group in group_advisories(advisories).items():
            if is_failing_vulnerability(merge_advisories(group), **criteria):
                vulnerable_package["failing_keys"].add(group_key)

    return [
        {
            "label": label,
            "locations": sorted(vulnerable_package["locations"]),
            "vulnerabilities": [
                {
                    **merge_advisories(group),
                    "is_failing": group_key in vulnerable_package["failing_keys"],
                }
                for group_key, group in group_advisories(
                    vulnerable_package["advisories"]
                ).items()
            ],
        }
        for label, vulnerable_package in vulnerable_packages.items()
    ]


def get_fixed_by_label(vulnerability, package_label):
    """Return the versions fixing the ``vulnerability``."""
    if vulnerability["has_unknown_fixes"]:
        return "fix unknown"

    # The full PURL is only needed when the fix is in another package.
    package_prefix = f"{package_label.rsplit('@', 1)[0]}@"
    fixed_by = {
        unquote(purl.removeprefix(package_prefix).split("?")[0])
        for purl in vulnerability["fixed_by_packages"]
    }
    return f"fixed by {', '.join(sorted(fixed_by))}" if fixed_by else "no fix"


def get_max_risk_score(package):
    return max(entry["risk_score"] for entry in package["vulnerabilities"])


def get_vulnerability_sort_key(vulnerability):
    return -vulnerability["risk_score"], vulnerability["identifiers"]


def get_package_sort_key(package):
    vulnerabilities_count = len(package["vulnerabilities"])
    return -get_max_risk_score(package), -vulnerabilities_count, package["label"]


def select_packages(packages, is_failing):
    """Return the sorted packages, limited to their (not) failing vulnerabilities."""
    selected_packages = []
    for package in packages:
        vulnerabilities = [
            vulnerability
            for vulnerability in package["vulnerabilities"]
            if vulnerability["is_failing"] == is_failing
        ]
        if vulnerabilities:
            vulnerabilities.sort(key=get_vulnerability_sort_key)
            selected_packages.append({**package, "vulnerabilities": vulnerabilities})
    return sorted(selected_packages, key=get_package_sort_key)


def count_vulnerabilities(packages):
    return sum(len(package["vulnerabilities"]) for package in packages)


def get_short_location(package):
    """Return the end of the first location, and the number of other ones."""
    if not package["locations"]:
        return ""

    location, *other_locations = package["locations"]
    parts = location.split("/")
    if len(parts) > LOCATION_PARTS:
        location = "/".join(["...", *parts[-LOCATION_PARTS:]])
    return f"{location} (+{len(other_locations)})" if other_locations else location


def escape_text(value):
    """Return the ``value`` without control characters and CI logging commands."""
    printable_value = "".join(
        character if character.isprintable() else repr(character)[1:-1]
        for character in str(value)
    )
    # The CI services run the "::" commands at the start of a line, and the "##vso["
    # and "##[" ones anywhere in a line.
    return re.sub(r"#(?=#)|^\s*:(?=:)", r"\g<0> ", printable_value)


def align_columns(rows, max_width):
    """Return the ``rows`` as lines, with their columns aligned."""
    widths = [
        min(max(map(len, column)), max_width) for column in zip(*rows, strict=True)
    ]
    return [
        "  ".join(
            cell.ljust(width) for cell, width in zip(row, widths, strict=True)
        ).rstrip()
        for row in rows
    ]


def get_vulnerability_row(vulnerability, package, show_details):
    """Return the text cells of the ``vulnerability``."""
    identifier, *aliases = vulnerability["identifiers"]
    risk_score = vulnerability["risk_score"]
    cells = [identifier, f"risk {risk_score}" if risk_score else "no score"]
    if show_details:
        for field_name, label in DETAIL_LABELS.items():
            value = vulnerability[field_name]
            cells.append(f"{label} {value}" if value else f"no {label}")

    cells += [get_fixed_by_label(vulnerability, package["label"]), ", ".join(aliases)]
    return [escape_text(cell) for cell in cells]


def get_vulnerabilities_lines(packages, show_details):
    """Return one line per vulnerability, grouped by package."""
    rows = [
        get_vulnerability_row(vulnerability, package, show_details)
        for package in packages
        for vulnerability in package["vulnerabilities"]
    ]
    aligned_rows = iter(align_columns(rows, max_width=40))

    lines = []
    for package in packages:
        lines.append(escape_text(package["label"]))
        short_location = get_short_location(package)
        locations = package["locations"] if show_details else [short_location]
        lines += [f"  found in: {escape_text(path)}" for path in locations if path]
        lines += [f"  {next(aligned_rows)}" for _ in package["vulnerabilities"]]
    return lines


def get_packages_lines(packages):
    """Return one line per package."""
    counts = [str(len(package["vulnerabilities"])) for package in packages]
    count_width = max(map(len, counts))
    rows = []
    for package, count in zip(packages, counts, strict=True):
        max_risk_score = get_max_risk_score(package)
        max_risk = f"max risk {max_risk_score}" if max_risk_score else "no score"
        rows.append([escape_text(package["label"]), count.rjust(count_width), max_risk])
    return [f"  {line}" for line in align_columns(rows, max_width=80)]


def get_report(packages, criteria, show_details=False):
    """Return the report, the vulnerabilities failing the check first."""
    failing_packages = select_packages(packages, is_failing=True)
    other_packages = select_packages(packages, is_failing=False)

    lines = [
        f"Failing vulnerabilities: {count_vulnerabilities(failing_packages)} "
        f"of {count_vulnerabilities(packages)}, "
        f"in {len(failing_packages)} of {len(packages)} packages",
        f"Criteria: {escape_text(criteria)}",
    ]
    if failing_packages:
        lines.append("")
        lines += get_vulnerabilities_lines(failing_packages, show_details)

    if other_packages:
        lines += [
            "",
            f"Other vulnerabilities: {count_vulnerabilities(other_packages)}, "
            f"in {len(other_packages)} packages",
        ]
        if show_details:
            lines += get_vulnerabilities_lines(other_packages, show_details)
        else:
            lines += get_packages_lines(other_packages)

    return "\n".join(lines)

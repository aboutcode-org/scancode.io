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

from collections import defaultdict
from itertools import chain

from django.db.models import Q

from scanpipe.models import PACKAGE_URL_FIELDS
from scanpipe.models import ComplianceAlertMixin
from scanpipe.pipes import flag
from scanpipe.pipes import scancode
from scanpipe.pipes.vulnerablecode import get_plain_purl
from scanpipe.templatetags.scanpipe_tags import is_http_url

"""
A common compliance pattern for images is to store known licenses in a /licenses
directory and the corresponding source code archives, for packages that are
redistributable in source form, in a /sourcemirror directory; both at the root of
an image (VM or container image).

Usage example within a Pipeline:

def analyze_licenses_and_sources(self):
    util.flag_compliance_files(self.project)
    util.analyze_compliance_licenses(self.project)
"""


def flag_compliance_files(project):
    """Flag compliance files status for the provided `project`."""
    compliance_dirs = {
        "/licenses": flag.COMPLIANCE_LICENSES,
        "/sourcemirror": flag.COMPLIANCE_SOURCEMIRROR,
    }

    qs = project.codebaseresources.no_status()

    for path, status in compliance_dirs.items():
        lookups = Q(rootfs_path=path) | Q(rootfs_path__startswith=f"{path}/")
        qs.filter(lookups).update(status=status)


def analyze_compliance_licenses(project):
    """Scan compliance licenses status for the provided `project`."""
    qs = project.codebaseresources.status(flag.COMPLIANCE_LICENSES)

    for codebase_resource in qs:
        scan_results, scan_errors = scancode.scan_file(codebase_resource.location)
        codebase_resource.set_scan_results(scan_results)


def group_compliance_alerts_by_severity(queryset):
    """
    Group compliance alerts by their severity for a given queryset.

    This function iterates through a queryset of instances, grouping each instance
    by its compliance alert severity level. It returns a dictionary where each key
    is a severity level (e.g., "error", "warning"), and the value is a list of
    string representations of the instances associated with that severity.
    """
    compliance_alerts = defaultdict(list)
    severity_levels = ComplianceAlertMixin.COMPLIANCE_SEVERITY_MAP

    for instance in queryset:
        compliance_alerts[instance.compliance_alert].append(str(instance))

    # Sort keys for consistent ordering (["error", "warning", "missing"])
    sorted_keys = sorted(
        compliance_alerts.keys(),
        key=lambda label: severity_levels.get(label, len(severity_levels)),
        reverse=True,
    )

    sorted_compliance_alerts = {
        label: compliance_alerts[label] for label in sorted_keys
    }
    return sorted_compliance_alerts


def get_project_compliance_alerts(project, fail_level="error"):
    """
    Retrieve compliance alerts for a given project at a specified severity level.

    This function checks for compliance alerts in the provided project, filtering them
    by the specified severity level (e.g., "error", "warning"). It gathers compliance
    alerts for both discovered packages and codebase resources, and returns them in
    a structured dictionary.
    """
    package_qs = (
        project.discoveredpackages.compliance_issues(severity=fail_level)
        .only(*PACKAGE_URL_FIELDS, "compliance_alert")
        .order_by(*PACKAGE_URL_FIELDS)
    )
    licenses_qs = (
        project.discoveredlicenses.compliance_issues(severity=fail_level)
        .only("identifier", "compliance_alert")
        .order_by("identifier")
    )
    resource_qs = (
        project.codebaseresources.compliance_issues(severity=fail_level)
        .only("path", "compliance_alert")
        .order_by("path")
    )

    queryset_mapping = {
        "packages": package_qs,
        "license_detections": licenses_qs,
        "resources": resource_qs,
    }

    project_compliance_alerts = {
        model_name: compliance_alerts
        for model_name, queryset in queryset_mapping.items()
        if (compliance_alerts := group_compliance_alerts_by_severity(queryset))
    }

    return project_compliance_alerts


# From the lowest to the highest priority
SSVC_DECISIONS = ["Track", "Track*", "Attend", "Act"]
REACHABLE_VALUES = ["no", "unknown", "yes"]

SCORE_FIELDS = ["risk_score", "exploitability", "weighted_severity"]


def get_highest(values, ordered_values):
    """Return the last of the ``ordered_values`` that is in ``values``."""
    known_values = set(values).intersection(ordered_values)
    return max(known_values, key=ordered_values.index, default="")


def get_identifiers(advisory):
    """Return the main identifier of the ``advisory``, followed by its aliases."""
    # The inventories exported before v38 only have a vulnerability_id.
    main_identifier = (
        advisory.get("advisory_id")
        or advisory.get("advisory_uid")
        or advisory.get("vulnerability_id")
        or "unknown"
    )
    # Some are prefixed for the packages with many vulnerabilities: "linux/CVE-1".
    return [main_identifier.split("/")[-1], *(advisory.get("aliases") or [])]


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
    reachable_values = {
        advisory.get("is_reachable") or "unknown" for advisory in advisories
    }
    fixes = [advisory.get("fixed_by_packages") for advisory in advisories]
    fixed_by_packages = list(dict.fromkeys(chain.from_iterable(filter(None, fixes))))
    urls = [advisory.get("resource_url") for advisory in advisories]

    return {
        "identifiers": list(dict.fromkeys(identifiers)),
        **max_scores,
        "ssvc_decision": get_highest(ssvc_decisions, SSVC_DECISIONS),
        "reachable": get_highest(reachable_values, REACHABLE_VALUES),
        "fixed_by_packages": fixed_by_packages,
        "has_unknown_fixes": not fixed_by_packages and None in fixes,
        "resource_url": next(filter(is_http_url, urls), ""),
    }


def is_failing_vulnerability(
    vulnerability,
    min_scores=None,
    min_ssvc_decision=None,
    only_fixed=False,
    exclude_unreachable=False,
    ignore_unscored=False,
):
    """Return True if the merged ``vulnerability`` matches all the criteria."""
    has_fix = vulnerability["fixed_by_packages"] or vulnerability["has_unknown_fixes"]
    if only_fixed and not has_fix:
        return False

    if exclude_unreachable and vulnerability["reachable"] == "no":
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
        return (
            ssvc_decision in SSVC_DECISIONS[SSVC_DECISIONS.index(min_ssvc_decision) :]
        )

    return True


def check_project_vulnerabilities(
    project, package_types=None, excluded_package_types=None, **criteria
):
    """Return the vulnerable packages, with their checked vulnerabilities."""
    packages = project.discoveredpackages.vulnerable_ordered(extra=["datafile_paths"])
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
        # The qualifiers and subpath are ignored by the vulnerabilities lookup.
        package_url = affected_object.package_url
        label = get_plain_purl(package_url) if package_url else str(affected_object)
        vulnerable_package = vulnerable_packages.setdefault(
            label, {"locations": set(), "advisories": [], "failing_keys": set()}
        )
        advisories = affected_object.affected_by_vulnerabilities
        vulnerable_package["advisories"] += advisories
        if location:
            vulnerable_package["locations"].add(location)

        is_excluded = affected_object.type in (excluded_package_types or [])
        if is_excluded or (package_types and affected_object.type not in package_types):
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

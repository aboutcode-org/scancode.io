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


def get_highest(values, ordered_values):
    """Return the last of the ``ordered_values`` that is in ``values``."""
    known_values = [value for value in ordered_values if value in values]
    return known_values[-1] if known_values else ""


def get_vulnerability_score(vulnerability, field_name):
    """Return the score as a float, 0 when there is no value."""
    # VulnerableCode provides strings for the packages with many vulnerabilities.
    return float(vulnerability.get(field_name) or 0)


def get_ssvc_decision(vulnerability):
    """Return the highest priority SSVC decision, or an empty string without any."""
    # The key differs for the packages with many vulnerabilities.
    ssvc_trees = (
        vulnerability.get("ssvc_trees") or vulnerability.get("related_ssvc_trees") or []
    )
    decisions = {ssvc_tree.get("decision") for ssvc_tree in ssvc_trees}
    return get_highest(decisions, SSVC_DECISIONS)


def is_failing_vulnerability(
    vulnerability,
    min_scores=None,
    min_ssvc_decision=None,
    only_fixed=False,
    exclude_unreachable=False,
    ignore_unscored=False,
):
    """Return True if the ``vulnerability`` matches all the provided criteria."""
    # Unlike an empty list, a missing value means that the fixes are unknown.
    has_no_fix = vulnerability.get("fixed_by_packages") == []
    if only_fixed and has_no_fix:
        return False

    if exclude_unreachable and vulnerability.get("is_reachable") == "no":
        return False

    for field_name, min_score in (min_scores or {}).items():
        score = get_vulnerability_score(vulnerability, field_name)
        # VulnerableCode provides a 0 severity when there is no severity data.
        if not score:
            if ignore_unscored:
                return False
        elif score < min_score:
            return False

    if min_ssvc_decision:
        ssvc_decision = get_ssvc_decision(vulnerability)
        if not ssvc_decision:
            return not ignore_unscored
        return SSVC_DECISIONS.index(ssvc_decision) >= SSVC_DECISIONS.index(
            min_ssvc_decision
        )

    return True


def check_project_vulnerabilities(
    project, package_types=None, excluded_package_types=None, **criteria
):
    """Return the ``locations`` and checked ``advisories`` of each vulnerable PURL."""
    packages = project.discoveredpackages.vulnerable_ordered(extra=["datafile_paths"])
    dependencies = project.discovereddependencies.vulnerable_ordered(
        extra=["datafile_resource__path"]
    ).select_related("datafile_resource")
    located_objects = chain(
        ((package, package.datafile_paths[:1]) for package in packages),
        ((dependency, [dependency.datafile_path]) for dependency in dependencies),
    )

    checked_packages = {}
    for affected_object, locations in located_objects:
        object_type = affected_object.type
        is_checked_type = (
            not package_types or object_type in package_types
        ) and object_type not in (excluded_package_types or [])

        # The qualifiers and subpath are ignored by the vulnerabilities lookup.
        package_url = affected_object.package_url
        label = get_plain_purl(package_url) if package_url else str(affected_object)
        checked_package = checked_packages.setdefault(
            label, {"locations": {}, "advisories": []}
        )

        for location in locations:
            if location:
                checked_package["locations"][location] = None

        for vulnerability in affected_object.affected_by_vulnerabilities:
            is_failing = is_checked_type and is_failing_vulnerability(
                vulnerability, **criteria
            )
            checked_package["advisories"].append((vulnerability, is_failing))

    return checked_packages

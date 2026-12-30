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

import json
import logging
from fnmatch import fnmatch

from license_expression import ExpressionError
from license_expression import Licensing
from license_expression import combine_expressions

from scanpipe.pipes import flag

logger = logging.getLogger(__name__)

LICENSE_VALIDATION_IGNORE_PATTERNS = [
    "*/tests/*",
    "*/test/*",
    "*.sh",
]

# Licenses that are not useful for validating package license integrity.
IGNORED_LICENSES = [
    "free-unknown",
    "unknown",
    "unknown-license-reference",
    "unknown-spdx",
]


def validate_package_license_integrity(project, scan_output_location=None):
    """Validate the correctness of the package license."""
    licensing = Licensing()

    from_resources = project.codebaseresources.from_codebase()
    base_resources = (
        from_resources if from_resources.exists() else project.codebaseresources.all()
    )
    resources = base_resources.has_license_expression()

    scan_output = scan_output_location or project.get_latest_output(filename="scancode")
    license_text_rule_ids = get_license_text_rule_identifiers(scan_output)

    detected_expr = collect_detected_licenses(
        resources,
        LICENSE_VALIDATION_IGNORE_PATTERNS,
        licensing=licensing,
        license_text_rule_ids=license_text_rule_ids,
    )
    if detected_expr is None:
        return

    detected_lic_exp = str(licensing.dedup(detected_expr))

    for package in project.discoveredpackages.all():
        package_lic = package.get_declared_license_expression()
        if not package_lic:
            continue

        if licensing.is_equivalent(detected_expr, package_lic):
            # Clear any previous mismatch state so re-runs are idempotent.
            if package.has_license_issue or package.extra_data.get("issues"):
                extra_data = {
                    key: value
                    for key, value in package.extra_data.items()
                    if key != "issues"
                }
                package.update(has_license_issue=False, extra_data=extra_data)
            continue

        issue = {
            "issue_type": "License Mismatch",
            "declared_license": package_lic,
            "detected_codebase_license": detected_lic_exp,
        }
        # Replace the previous issues list instead of appending to it so
        # re-runs do not duplicate the same entry.
        package.update(
            extra_data={**package.extra_data, "issues": [issue]},
            has_license_issue=True,
        )

        for datafile_path in package.datafile_paths:
            datafile_resource = project.codebaseresources.filter(
                path=datafile_path
            ).first()
            if not datafile_resource:
                continue
            datafile_resource.update(status=flag.LICENSE_MISMATCH)
            datafile_resource.update_extra_data({"issues": [issue]})


def contains_ignore_pattern(resource_path, ignore_patterns):
    """Check if the resource path matches any of the ignore patterns."""
    for pattern in ignore_patterns:
        if fnmatch(resource_path, pattern):
            return True
    return False


def filter_ignored_licenses(license_expression, licensing):
    """Filter out ignored licenses from a license expression."""
    if license_expression is None:
        return

    if isinstance(license_expression, licensing.Symbol):
        if (
            hasattr(license_expression, "key")
            and license_expression.key in IGNORED_LICENSES
        ):
            return
        return license_expression

    if isinstance(license_expression, licensing.AND):
        return handle_operator_expression(license_expression, licensing, licensing.AND)

    if isinstance(license_expression, licensing.OR):
        return handle_operator_expression(license_expression, licensing, licensing.OR)

    return license_expression


def handle_operator_expression(expression, licensing, operator):
    """
    Process AND/OR operations in a license expression, filtering out
    ignored licenses.
    """
    args = []
    for arg in expression.args:
        filtered_arg = filter_ignored_licenses(arg, licensing)
        if filtered_arg is not None:
            args.append(filtered_arg)
    if not args:
        return
    if len(args) == 1:
        return args[0]

    return operator(*args)


def get_license_text_rule_identifiers(scan_output_location):
    """
    Return the set of rule identifiers flagged as ``is_license_text`` in
    a ScanCode-toolkit JSON scan's ``license_rule_references``.
    """
    license_text_rule_ids = set()
    if not scan_output_location:
        return license_text_rule_ids

    try:
        with open(scan_output_location) as scan_file:
            scan_data = json.load(scan_file)
    except (OSError, ValueError):
        return license_text_rule_ids

    rule_references = scan_data.get("license_rule_references") or []
    for rule in rule_references:
        identifier = rule.get("identifier")
        if rule.get("is_license_text") and identifier:
            license_text_rule_ids.add(identifier)

    return license_text_rule_ids


def match_is_license_text(match, license_text_rule_ids=None):
    """
    Return True if the matched rule is a full license text rather than a
    notice, tag, or reference.

    Return False if the identifier is missing or unknown, or if the rule
    is not a license text.
    """
    identifier = match.get("rule_identifier")
    if not identifier or not license_text_rule_ids:
        return False
    return identifier in license_text_rule_ids


def collect_match_expressions(resource, licensing, license_text_rule_ids=None):
    """
    Yield (is_text, expression) pairs for each match on the resource,
    where expression is a parsed and filtered LicenseExpression for that
    individual match.
    """
    for detection in resource.license_detections:
        for match in detection.get("matches"):
            expression = match.get("license_expression")
            if not expression:
                continue
            try:
                parsed = licensing.parse(expression)
            except ExpressionError:
                logger.warning(
                    "Failed to parse the license expression: %s at %s",
                    expression,
                    resource.path,
                )
                continue
            filtered = filter_ignored_licenses(parsed, licensing)
            if filtered is None:
                continue
            yield match_is_license_text(match, license_text_rule_ids), filtered


def combine_license_groups(text_licenses, other_licenses, licensing):
    """
    Combine text licenses with OR and other licenses with AND, then join
    the two groups with AND.

    Multiple license text files in a project such as COPYING, COPYING3,
    COPYING.LESSER are alternatives, so text detections are OR'd together.
    `AND` requirements come from notices, tags, or references elsewhere.

    Return None if both groups are empty.
    """
    parts = []
    if text_licenses:
        parts.append(
            combine_expressions(text_licenses, relation="OR", licensing=licensing)
        )
    if other_licenses:
        parts.append(
            combine_expressions(other_licenses, relation="AND", licensing=licensing)
        )

    if not parts:
        return

    return combine_expressions(parts, relation="AND", licensing=licensing)


def collect_detected_licenses(
    resources,
    ignore_patterns,
    package_uid=None,
    licensing=None,
    license_text_rule_ids=None,
):
    """
    Collect detected licenses from resources, ignoring the defined patterns.

    Return a single LicenseExpression combining both groups with AND, or
    None if there is nothing to combine.
    """
    licensing = licensing or Licensing()

    text_licenses = []
    other_licenses = []

    for resource in resources:
        if contains_ignore_pattern(resource.path, ignore_patterns):
            continue

        if package_uid and package_uid not in resource.for_packages:
            continue

        for is_text, filtered in collect_match_expressions(
            resource, licensing, license_text_rule_ids=license_text_rule_ids
        ):
            if is_text:
                if filtered not in text_licenses:
                    text_licenses.append(filtered)
            else:
                if filtered not in other_licenses:
                    other_licenses.append(filtered)

    return combine_license_groups(text_licenses, other_licenses, licensing)

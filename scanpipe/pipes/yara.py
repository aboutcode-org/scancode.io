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
from dataclasses import dataclass
from pathlib import Path

try:
    import yara_x
except ImportError:
    yara_x = None

from packageurl import PackageURL

from aboutcode.pipeline import LoopProgress
from scanpipe.models import DiscoveredPackage
from scanpipe.pipes import flag

# See https://github.com/aboutcode-org/scancode.io/issues/2403
DEFAULT_RULES_DIR = Path(__file__).parent / "yara_rules"
DEFAULT_SCAN_TIMEOUT = 60


class InvalidYaraRules(Exception):
    pass


def is_available():
    """Return True if the yara-x library is installed and available."""
    return yara_x is not None


@dataclass
class MatchedString:
    identifier: str
    value: str


@dataclass
class MatchResult:
    rule: str
    purl: PackageURL
    matched_strings: list[MatchedString]

    def matched_strings_dict(self):
        """Format matched strings as an identifier-to-value dictionary."""
        return {
            matched_string.identifier: matched_string.value
            for matched_string in self.matched_strings
        }


def compile_rules(rules_directory=DEFAULT_RULES_DIR):
    """Compile YARA rules from a directory of .yar files."""
    rules_directory = Path(rules_directory)
    if not rules_directory.is_dir():
        raise InvalidYaraRules(
            f"YARA rules directory does not exist: {rules_directory}"
        )

    rule_files = sorted(rules_directory.glob("*.yar"))
    if not rule_files:
        raise InvalidYaraRules(
            f"No .yar rule files found in directory: {rules_directory}"
        )

    compiler = yara_x.Compiler()
    try:
        for rule_file in rule_files:
            compiler.new_namespace(namespace=rule_file.stem)
            compiler.add_source(src=rule_file.read_text(), origin=str(rule_file))
        rules = compiler.build()
    except (OSError, yara_x.CompileError) as error:
        raise InvalidYaraRules(
            f"Failed to compile YARA rules from {rules_directory}: {error}"
        ) from error

    # Validate that each YARA rule has a valid base_purl
    for rule in rules:
        base_purl = dict(rule.metadata).get("base_purl")
        if not base_purl:
            raise InvalidYaraRules(f"Rule {rule.identifier} is missing base_purl.")
        try:
            PackageURL.from_string(base_purl)
        except ValueError as error:
            raise InvalidYaraRules(
                f"Rule {rule.identifier} has an invalid base_purl: {error}"
            ) from error

    return rules


def scan_file(location, rules, timeout=DEFAULT_SCAN_TIMEOUT):
    """Scan a codebase file and return matching package details."""
    file_resource_bytes = Path(location).read_bytes()
    scanner = yara_x.Scanner(rules=rules)
    scanner.set_timeout(seconds=timeout)
    scan_results = scanner.scan(data=file_resource_bytes)
    return build_match_results(
        yara_matches=scan_results.matching_rules,
        file_resource_bytes=file_resource_bytes,
    )


def build_match_results(yara_matches, file_resource_bytes):
    package_results = []
    for match in yara_matches:
        metadata = dict(match.metadata)
        base_purl = PackageURL.from_string(metadata["base_purl"])
        matched_strings = extract_matched_strings(
            yara_match=match,
            file_resource_bytes=file_resource_bytes,
        )
        version_strings = [
            matched_string.value
            for matched_string in matched_strings
            if matched_string.identifier.startswith("$version")
        ]

        version = extract_version(version_strings)
        purl_data = base_purl.to_dict()
        purl_data["version"] = version
        purl = PackageURL(**purl_data)

        package_results.append(
            MatchResult(
                rule=match.identifier,
                purl=purl,
                matched_strings=matched_strings,
            )
        )

    return package_results


def extract_matched_strings(yara_match, file_resource_bytes):
    """
    Return a list of ``MatchedString`` from a YARA-X match.

    yara_match.patterns contains all rule patterns that matched in the file.
    Each pattern can match at multiple file offsets (`matches`).
    """
    matched_strings = []
    for pattern in yara_match.patterns:
        for match in pattern.matches:
            matched_bytes = file_resource_bytes[
                match.offset : match.offset + match.length
            ]
            # Decode binary safely and strip NUL bytes (rejected by Postgres JSONB)
            text = (
                matched_bytes.decode("utf-8", errors="replace")
                .replace("\x00", "")
                .strip()
            )
            if text:
                matched_strings.append(
                    MatchedString(identifier=pattern.identifier, value=text)
                )
                break
    return matched_strings


def extract_version(version_strings):
    """Extract clean version number from matched version strings."""
    for text in version_strings:
        if match := re.search(r"\d+(?:\.\d+)+[a-zA-Z0-9._-]*", text):
            return match.group(0).rstrip(".-")


def match_resources_by_yara(project, logger=None):
    """
    Iterate through codebase files, scan each resource with compiled YARA rules,
    and create ``DiscoveredPackage`` records linked to the matched resources.
    """
    project_files = project.codebaseresources.files().exclude(
        status__startswith="ignored-"
    )
    resource_count = project_files.count()
    if not resource_count:
        return

    rules = compile_rules()
    if logger:
        logger(f"Scanning {resource_count} resources with YARA rules.")

    progress = LoopProgress(total_iterations=resource_count, logger=logger)
    matched_count = 0
    resources_by_purl = defaultdict(list)

    for codebase_resource in progress.iter(project_files.iterator(chunk_size=2000)):
        try:
            matches = scan_file(location=codebase_resource.location, rules=rules)
        except (OSError, yara_x.ScanError, yara_x.TimeoutError) as error:
            project.add_error(
                model="match_resources_by_yara",
                exception=error,
                object_instance=codebase_resource,
            )
            continue

        if not matches:
            continue

        yara_rules = [match.rule for match in matches]
        matched_strings = {}
        for match in matches:
            resources_by_purl[match.purl].append(codebase_resource)
            matched_strings[match.rule] = match.matched_strings_dict()

        resource_extra_data = {
            "yara_rules": yara_rules,
            "matched_strings": matched_strings,
        }

        codebase_resource.update_extra_data(resource_extra_data)
        if codebase_resource.status in (flag.NO_STATUS, flag.SCANNED):
            codebase_resource.update(status=flag.MATCHED_BY_YARA_RULE)
        matched_count += 1

    add_resources_to_discovered_packages(
        project=project,
        resources_by_purl=resources_by_purl,
    )

    if logger:
        logger(f"{matched_count:,d} resources matched via YARA rules.")


def add_resources_to_discovered_packages(project, resources_by_purl):
    for purl, resources in resources_by_purl.items():
        purl_data = purl.to_dict()
        lookup = DiscoveredPackage.extract_purl_data(purl_data)
        package = project.discoveredpackages.filter(**lookup).first()
        if not package:
            package = DiscoveredPackage.create_from_data(
                project=project,
                package_data=purl_data,
            )
        package.add_resources(resources)

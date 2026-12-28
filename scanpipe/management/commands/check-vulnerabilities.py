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

import argparse
import re
import sys

from django.core.management.base import CommandError

from scanpipe.management.commands import ProjectCommand
from scanpipe.pipes.compliance import SSVC_DECISIONS
from scanpipe.pipes.compliance import check_project_vulnerabilities
from scanpipe.pipes.compliance import get_ssvc_decision
from scanpipe.pipes.compliance import get_vulnerability_score

SCORE_LABELS = {
    "risk_score": "risk score",
    "exploitability": "exploitability",
    "weighted_severity": "weighted severity",
}


def bounded_score(maximum):
    """Return an argument type accepting the scores from 0 to ``maximum``."""

    def score(value):
        score_value = float(value)
        # Also rejects "nan", any comparison with it is False.
        if not 0 <= score_value <= maximum:
            raise argparse.ArgumentTypeError(f"{value} is not between 0 and {maximum}")
        return score_value

    return score


class Command(ProjectCommand):
    help = (
        "Check for known vulnerabilities in the discovered packages and dependencies "
        "of a Project. Exit with a non-zero status if at least one vulnerability "
        "matches all the provided criteria. Without criteria, any vulnerability "
        "matches. "
        "Requires the `find_vulnerabilities` pipeline to be executed beforehand."
    )

    def add_arguments(self, parser):
        super().add_arguments(parser)
        parser.add_argument(
            "--min-risk-score",
            type=bounded_score(10),
            metavar="SCORE",
            help=(
                "Fail only on a risk score of at least this value, from 0 to 10. "
                "The risk score is the weighted severity multiplied by the "
                "exploitability: it cannot exceed 5 with an exploitability of 0.5."
            ),
        )
        parser.add_argument(
            "--min-exploitability",
            type=bounded_score(2),
            metavar="SCORE",
            help=(
                "Fail only on an exploitability of at least this value: 0.5 (no known "
                "exploit), 1 (exploit script published), or 2 (known exploit, or high "
                "probability of exploitation)."
            ),
        )
        parser.add_argument(
            "--min-weighted-severity",
            type=bounded_score(10),
            metavar="SCORE",
            help=(
                "Fail only on a weighted severity of at least this value, from 0 to 10."
            ),
        )
        parser.add_argument(
            "--min-ssvc-decision",
            choices=SSVC_DECISIONS,
            help="Fail only on an SSVC decision of at least this priority.",
        )
        parser.add_argument(
            "--only-fixed",
            action="store_true",
            help=(
                "Do not fail on the vulnerabilities without a fixed version available. "
                "They still fail the check when the fixes are unknown."
            ),
        )
        parser.add_argument(
            "--exclude-unreachable",
            action="store_true",
            help=(
                "Do not fail on the vulnerabilities reported as not reachable. "
                "Requires the `analyze_symbols_reachability` pipeline to be executed "
                "beforehand."
            ),
        )
        parser.add_argument(
            "--package-type",
            action="append",
            dest="package_types",
            metavar="TYPE",
            help=(
                "Fail only on the packages and dependencies of this PURL type, such as "
                "`pypi`. This option can be provided multiple times."
            ),
        )
        parser.add_argument(
            "--exclude-package-type",
            action="append",
            dest="excluded_package_types",
            metavar="TYPE",
            help=(
                "Do not fail on the packages and dependencies of this PURL type, such "
                "as `deb`. This option can be provided multiple times."
            ),
        )
        parser.add_argument(
            "--ignore-unscored",
            action="store_true",
            help=(
                "Do not fail on the vulnerabilities without a value for one of the "
                "provided `--min-*` options. They fail the check by default."
            ),
        )

    def handle(self, *args, **options):
        super().handle(*args, **options)

        min_scores = {
            field_name: options[f"min_{field_name}"]
            for field_name in SCORE_LABELS
            if options[f"min_{field_name}"] is not None
        }

        has_min_option = min_scores or options["min_ssvc_decision"]
        if options["ignore_unscored"] and not has_min_option:
            raise CommandError("--ignore-unscored requires one of the --min-* options.")

        package_types = options["package_types"] or []
        excluded_package_types = options["excluded_package_types"] or []
        if set(package_types) & set(excluded_package_types):
            raise CommandError(
                "The same type is provided to --package-type and "
                "--exclude-package-type."
            )
        self.check_package_types(package_types)

        entries_by_advisory = check_project_vulnerabilities(
            project=self.project,
            package_types=package_types,
            excluded_package_types=excluded_package_types,
            min_scores=min_scores,
            min_ssvc_decision=options["min_ssvc_decision"],
            only_fixed=options["only_fixed"],
            exclude_unreachable=options["exclude_unreachable"],
            ignore_unscored=options["ignore_unscored"],
        )

        failing = {}
        others = {}
        for advisory_uid, entries in entries_by_advisory.items():
            has_failing_entry = any(is_failing for _, _, is_failing in entries)
            section = failing if has_failing_entry else others
            section[advisory_uid] = entries

        if not failing:
            self.check_pipeline_executed()

        if self.verbosity > 0:
            self.write_report(failing, others)

        sys.exit(1 if failing else 0)

    def check_package_types(self, package_types):
        """Raise an error when none of the ``package_types`` is in the project."""
        packages = self.project.discoveredpackages.order_by()
        dependencies = self.project.discovereddependencies.order_by()
        project_types = {
            *packages.values_list("type", flat=True).distinct(),
            *dependencies.values_list("type", flat=True).distinct(),
        }
        unknown_types = [
            package_type
            for package_type in package_types
            if package_type not in project_types
        ]
        if not unknown_types:
            return

        message = f"No package or dependency of type: {', '.join(unknown_types)}"
        if unknown_types == package_types:
            raise CommandError(message)
        self.stderr.write(f"Warning: {message}")

    def check_pipeline_executed(self):
        """Raise an error when the last vulnerabilities lookup is not successful."""
        runs = self.project.runs.filter(pipeline_name="find_vulnerabilities")
        last_run = runs.order_by("created_date").last()
        if not last_run or last_run.task_exitcode != 0:
            raise CommandError(
                "The check cannot pass: the find_vulnerabilities pipeline was not "
                "successfully executed on this project."
            )

        later_runs = self.project.runs.filter(created_date__gt=last_run.created_date)
        if any(not run.pipeline_class.is_addon for run in later_runs):
            raise CommandError(
                "The check cannot pass: the find_vulnerabilities pipeline needs to be "
                "executed again, as another pipeline was added after it."
            )

    def write_report(self, failing, others):
        """Write the failing vulnerabilities first, followed by the other ones."""
        if not failing and not others:
            self.stdout.write("No vulnerabilities found")
            return

        total = len(failing) + len(others)
        self.stderr.write(f"Failing vulnerabilities: {len(failing)} of {total}")
        self.write_vulnerabilities(failing)

        if others:
            self.stderr.write(f"Other vulnerabilities: {len(others)}")
            self.write_vulnerabilities(others)

    def write_vulnerabilities(self, entries_by_advisory):
        for advisory_uid, entries in entries_by_advisory.items():
            self.write_line(f"- {advisory_uid}")
            has_failing_entry = any(is_failing for _, _, is_failing in entries)

            for affected_object, vulnerability, is_failing in entries:
                is_excluded = has_failing_entry and not is_failing
                excluded_label = " (not failing)" if is_excluded else ""
                self.write_line(f"  > {affected_object}{excluded_label}")
                self.write_line(f"    {self.get_details(vulnerability)}")

    def write_line(self, line):
        """Write the ``line`` without control characters and CI logging commands."""
        # The values can come from a scanned file. A "##vso[" or "##[" prefix is a
        # command for the CI services, anywhere in a line.
        escaped_line = line.encode("unicode_escape").decode("ascii")
        self.stderr.write(re.sub("#(?=#)", "# ", escaped_line))

    @staticmethod
    def get_details(vulnerability):
        """Return the values of the ``vulnerability`` used by the criteria."""
        details = [
            f"{label}: {get_vulnerability_score(vulnerability, field_name) or 'none'}"
            for field_name, label in SCORE_LABELS.items()
        ]
        details.append(f"SSVC decision: {get_ssvc_decision(vulnerability) or 'none'}")

        if is_reachable := vulnerability.get("is_reachable"):
            details.append(f"reachable: {is_reachable}")

        fixed_by_packages = vulnerability.get("fixed_by_packages")
        if fixed_by_packages is None:
            fixed_by = "unknown"
        else:
            fixed_by = " ".join(fixed_by_packages) or "none"
        details.append(f"fixed by: {fixed_by}")

        return ", ".join(details)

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
import sys

from django.core.management.base import CommandError

from scanpipe.management.commands import ProjectCommand
from scanpipe.pipes.compliance import SCORE_LABELS
from scanpipe.pipes.compliance import SSVC_DECISIONS
from scanpipe.pipes.compliance import check_project_vulnerabilities
from scanpipe.pipes.vulnerability_report import DETAIL_LABELS
from scanpipe.pipes.vulnerability_report import escape_text
from scanpipe.pipes.vulnerability_report import get_markdown_report
from scanpipe.pipes.vulnerability_report import get_report_packages
from scanpipe.pipes.vulnerability_report import get_text_report

# The other addon pipelines do not add packages to the project.
ADDONS_ADDING_PACKAGES = ["find_origins", "match_to_matchcode"]


def can_add_packages(run):
    """Return True if the pipeline of the ``run`` can add packages to the project."""
    pipeline_class = run.pipeline_class
    # The class is missing when the pipeline is not available anymore.
    return (
        not pipeline_class
        or not pipeline_class.is_addon
        or run.pipeline_name in ADDONS_ADDING_PACKAGES
    )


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
        parser.add_argument(
            "--markdown",
            action="store_true",
            help=(
                "Also write the report in Markdown on the standard output, such as for "
                "a GitHub job summary. The text report is on the standard error."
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

        try:
            checked_packages = check_project_vulnerabilities(
                project=self.project,
                package_types=package_types,
                excluded_package_types=excluded_package_types,
                min_scores=min_scores,
                min_ssvc_decision=options["min_ssvc_decision"],
                only_fixed=options["only_fixed"],
                exclude_unreachable=options["exclude_unreachable"],
                ignore_unscored=options["ignore_unscored"],
            )
        except ValueError as error:
            raise CommandError(escape_text(error)) from None

        packages = get_report_packages(checked_packages)
        has_failing_vulnerability = any(
            vulnerability.is_failing
            for package in packages
            for vulnerability in package.vulnerabilities
        )

        if not has_failing_vulnerability:
            self.check_pipeline_executed()

        self.write_reports(packages, min_scores, options)
        sys.exit(1 if has_failing_vulnerability else 0)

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
        """Raise an error when some packages can be missing from the last lookup."""
        runs = self.project.runs.order_by("created_date")
        last_runs = {run.pipeline_name: run for run in runs}
        lookup_run = last_runs.pop("find_vulnerabilities", None)
        packages_runs = [run for run in last_runs.values() if can_add_packages(run)]

        if not lookup_run:
            raise CommandError(
                "The check cannot pass: the find_vulnerabilities pipeline was not "
                "executed on this project."
            )

        for run in [lookup_run, *packages_runs]:
            if run.created_date > lookup_run.created_date:
                raise CommandError(
                    "The check cannot pass: the find_vulnerabilities pipeline needs to "
                    "be executed again, as another pipeline was added after it."
                )
            if run.task_exitcode != 0:
                raise CommandError(
                    f"The check cannot pass: the {run.pipeline_name} pipeline was not "
                    f"successfully executed on this project."
                )

    def write_reports(self, packages, min_scores, options):
        """Write the text report, and the Markdown one when requested."""
        no_vulnerabilities = "No vulnerabilities found"
        report_options = {
            "packages": packages,
            "criteria": self.get_criteria_label(min_scores, options),
            "detail_fields": self.get_detail_fields(min_scores, options),
            "show_all": self.verbosity > 1,
        }

        if self.verbosity > 0:
            text_report = get_text_report(**report_options)
            self.stderr.write(text_report if packages else no_vulnerabilities)
        if options["markdown"]:
            markdown_report = get_markdown_report(**report_options)
            self.stdout.write(
                markdown_report if packages else f"## {no_vulnerabilities}"
            )

    def get_detail_fields(self, min_scores, options):
        """Return the fields used by the criteria, or all of them when verbose."""
        if self.verbosity > 1:
            return list(DETAIL_LABELS)

        used_fields = set(min_scores)
        if options["min_ssvc_decision"]:
            used_fields.add("ssvc_decision")
        if options["exclude_unreachable"]:
            used_fields.add("reachable")
        return [field_name for field_name in DETAIL_LABELS if field_name in used_fields]

    @staticmethod
    def get_criteria_label(min_scores, options):
        """Return a description of the provided criteria."""
        criteria = [
            f"{SCORE_LABELS[field_name]} >= {min_score:g}"
            for field_name, min_score in min_scores.items()
        ]
        if min_ssvc_decision := options["min_ssvc_decision"]:
            criteria.append(f"SSVC decision >= {min_ssvc_decision}")
        if criteria:
            unscored_status = "ignored" if options["ignore_unscored"] else "included"
            criteria.append(f"unscored {unscored_status}")
        if options["only_fixed"]:
            criteria.append("unfixed ignored")
        if options["exclude_unreachable"]:
            criteria.append("unreachable ignored")
        if package_types := options["package_types"]:
            criteria.append(f"only {' '.join(package_types)} packages")
        if excluded_package_types := options["excluded_package_types"]:
            criteria.append(f"{' '.join(excluded_package_types)} packages excluded")

        return ", ".join(criteria) or "any vulnerability"

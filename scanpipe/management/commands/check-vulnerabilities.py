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
from scanpipe.pipes.compliance import SCORE_FIELDS
from scanpipe.pipes.compliance import SSVC_DECISIONS
from scanpipe.pipes.compliance import check_project_vulnerabilities
from scanpipe.pipes.vulnerability_report import DETAIL_LABELS
from scanpipe.pipes.vulnerability_report import get_report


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
            "--exclude-package-type",
            action="append",
            default=[],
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
            for field_name in SCORE_FIELDS
            if options[f"min_{field_name}"] is not None
        }

        has_min_option = min_scores or options["min_ssvc_decision"]
        if options["ignore_unscored"] and not has_min_option:
            raise CommandError("--ignore-unscored requires one of the --min-* options.")

        packages = check_project_vulnerabilities(
            project=self.project,
            excluded_package_types=options["excluded_package_types"],
            min_scores=min_scores,
            min_ssvc_decision=options["min_ssvc_decision"],
            only_fixed=options["only_fixed"],
            exclude_unreachable=options["exclude_unreachable"],
            ignore_unscored=options["ignore_unscored"],
        )
        has_failing_vulnerability = any(
            vulnerability["is_failing"]
            for package in packages
            for vulnerability in package["vulnerabilities"]
        )

        if not has_failing_vulnerability:
            self.check_pipeline_executed()

        if self.verbosity > 0:
            self.write_report(packages, min_scores, options)

        sys.exit(1 if has_failing_vulnerability else 0)

    def check_pipeline_executed(self):
        """Raise an error when the last vulnerabilities lookup is not successful."""
        last_run = self.project.runs.filter(pipeline_name="find_vulnerabilities").last()
        if not last_run or last_run.task_exitcode != 0:
            raise CommandError(
                "The check cannot pass: the find_vulnerabilities pipeline was not "
                "successfully executed on this project."
            )

    def write_report(self, packages, min_scores, options):
        if not packages:
            self.stderr.write("No vulnerabilities found")
            return

        report = get_report(
            packages=packages,
            criteria=self.get_criteria_label(min_scores, options),
            detail_fields=self.get_detail_fields(min_scores, options),
            show_all=self.verbosity > 1,
        )
        self.stderr.write(report)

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
            f"{field_name.replace('_', ' ')} >= {min_score:g}"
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
        if excluded_package_types := options["excluded_package_types"]:
            criteria.append(f"{' '.join(excluded_package_types)} packages excluded")

        return ", ".join(criteria) or "any vulnerability"

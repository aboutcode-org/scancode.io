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

from django.core.exceptions import ValidationError

import saneyaml


def load_policies_yaml(policies_yaml):
    """Load provided ``policies_yaml``."""
    try:
        return saneyaml.load(policies_yaml)
    except saneyaml.YAMLError as e:
        raise ValidationError(f"Policies file format error: {e}")


def load_policies_file(policies_file, validate=True):
    """
    Load provided ``policies_file`` into a Python dictionary. The policies format
    is validated by default to ensure at least one policy type exists.
    """
    policies_dict = load_policies_yaml(policies_yaml=policies_file.read_text())
    if validate:
        validate_policies(policies_dict)
    return policies_dict


def validate_policies(policies_dict):
    """
    Return True if the provided ``policies_dict`` contains at least
    one supported policy type.
    """
    if not isinstance(policies_dict, dict):
        raise ValidationError("The `policies_dict` argument must be a dictionary.")

    supported_keys = {
        "license_policies",
        "license_clarity_thresholds",
        "scorecard_score_thresholds",
    }

    if not any(key in policies_dict for key in supported_keys):
        raise ValidationError(
            "At least one of the following policy types must be present: "
            f"{', '.join(sorted(supported_keys))}"
        )

    if license_policies := policies_dict.get("license_policies"):
        validate_license_policies(license_policies)

    return True


def validate_license_policies(license_policies):
    """Raise a ValidationError if the ``license_policies`` are not valid."""
    # The models import this module.
    from scanpipe.models import ComplianceAlertMixin

    is_list_of_dicts = isinstance(license_policies, list) and all(
        isinstance(policy, dict) for policy in license_policies
    )
    if not is_list_of_dicts:
        raise ValidationError("The `license_policies` must be a list of dictionaries.")

    supported_alerts = ["", *ComplianceAlertMixin.Compliance.values]
    for policy in license_policies:
        license_key = policy.get("license_key")
        if not license_key or not isinstance(license_key, str):
            raise ValidationError(
                "Each entry of the `license_policies` must have a `license_key` string."
            )

        compliance_alert = policy.get("compliance_alert")
        if compliance_alert is not None and compliance_alert not in supported_alerts:
            # The value is not displayed: nested YAML aliases expand exponentially.
            raise ValidationError(
                f"Invalid compliance_alert for license {license_key!r}. "
                f"Supported values: {', '.join(map(repr, supported_alerts))}."
            )


def make_license_policy_index(policies_dict):
    """Return an inverted index by ``key`` of the ``policies_list``."""
    validate_policies(policies_dict)

    license_policies = policies_dict.get("license_policies") or []
    return {policy.get("license_key"): policy for policy in license_policies}

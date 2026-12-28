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

import logging
import re


def escape_non_printable(value, max_length=None):
    """Return the ``value`` without control and invisible characters."""
    escaped_value = "".join(
        character
        if character.isprintable()
        else character.encode("unicode_escape").decode("ascii")
        for character in str(value)
    )
    if max_length and len(escaped_value) > max_length:
        return f"{escaped_value[:max_length]}..."
    return escaped_value


def escape_text(value, max_length=None):
    """Return the ``value`` without control characters and CI logging commands."""
    # The CI services run the "::" commands at the start of a line, and the "##vso["
    # and "##[" ones anywhere in a line.
    escaped_value = escape_non_printable(value, max_length)
    return re.sub(r"#(?=#)|^\s*:(?=:)", r"\g<0> ", escaped_value)


def escape_lines(value):
    """Return the ``value`` with each of its lines escaped."""
    return "\n".join(escape_text(line) for line in str(value).splitlines())


class EscapedFormatter(logging.Formatter):
    """Format the log records for the console, with their lines escaped."""

    def format(self, record):
        return escape_lines(super().format(record))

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

from urllib.parse import urlsplit

from django import template

from scancode_config import __version__ as scancode_toolkit_version

from scancodeio import __version__ as scancodeio_version
from scancodeio.auth import is_authenticated_when_required
from scanpipe.pipes.fetch import redact_url

register = template.Library()

register.filter(is_authenticated_when_required)
register.filter(redact_url)


@register.simple_tag
def scancodeio_version_tag():
    """Return the ScanCode.io version string."""
    return scancodeio_version.lstrip("v")


@register.simple_tag
def scancode_toolkit_version_tag():
    """Return the ScanCode toolkit version string."""
    return scancode_toolkit_version


@register.filter
def is_http_url(url):
    """Return True if the ``url`` uses the http or https scheme."""
    try:
        scheme = urlsplit(str(url)).scheme
    except ValueError:
        return False

    return scheme in {"http", "https"}

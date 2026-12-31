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

import os
import shutil
from pathlib import Path

from django.core.exceptions import FieldDoesNotExist
from django.core.validators import EMPTY_VALUES
from django.db import models

import openpyxl
from openpyxl.xml.constants import MAX_ROW
from typecode.contenttype import get_type

from scanpipe import pipes
from scanpipe.models import CodebaseRelation
from scanpipe.models import CodebaseResource
from scanpipe.models import DiscoveredDependency
from scanpipe.models import DiscoveredPackage
from scanpipe.pipes import scancode
from scanpipe.pipes.output import XLSX_EXCLUDE_FIELDS
from scanpipe.pipes.output import mappings_key_by_fieldname


def get_unique_filename(filename, dest_path):
    """
    Return a version of ``filename`` guaranteed to not collide with an
    existing file or directory in ``dest_path``, appending a numeric suffix
    when needed.
    """
    destination_dir = Path(dest_path)
    # A broken symlink does not exist, but a copy would create its target.
    if not (destination_dir / filename).exists(follow_symlinks=False):
        return filename

    stem, suffix = Path(filename).stem, Path(filename).suffix
    counter = 1
    while (destination_dir / f"{stem}_{counter}{suffix}").exists(follow_symlinks=False):
        counter += 1
    return f"{stem}_{counter}{suffix}"


def copy_input(input_location, dest_path):
    """Copy the ``input_location`` (file or directory) to the ``dest_path``."""
    input_path = Path(input_location)
    destination_dir = Path(dest_path)
    filename = get_unique_filename(input_path.name, destination_dir)
    destination = destination_dir / filename

    if input_path.is_dir():
        # Copy the symlinks as symlinks, as their target can be any file of the
        # server, for example in a cloned Git repository.
        shutil.copytree(input_location, destination, symlinks=True)
    else:
        if not os.path.exists(destination_dir):
            os.makedirs(destination_dir)
        shutil.copyfile(input_location, destination)

    return destination


def copy_inputs(input_locations, dest_path):
    """Copy the provided ``input_locations`` to the ``dest_path``."""
    for input_location in input_locations:
        copy_input(input_location, dest_path)


def move_input(input_location, dest_path):
    """Move the provided ``input_location`` to the ``dest_path``."""
    destination_dir = Path(dest_path)
    filename = get_unique_filename(Path(input_location).name, destination_dir)
    destination = destination_dir / filename
    shutil.move(input_location, destination)
    return destination


def move_inputs(inputs, dest_path):
    """Move the provided ``inputs`` to the ``dest_path``."""
    for input_location in inputs:
        move_input(input_location, dest_path)


def get_tool_name_from_scan_headers(scan_data):
    """Return the ``tool_name`` of the first header in the provided ``scan_data``."""
    if headers := scan_data.get("headers", []):
        first_header = headers[0]
        tool_name = first_header.get("tool_name", "")
        return tool_name


def get_extra_data_from_scan_headers(scan_data):
    """Return the ``extra_data`` of the first header in the provided ``scan_data``."""
    if headers := scan_data.get("headers", []):
        first_header = headers[0]
        if extra_data := first_header.get("extra_data"):
            return extra_data


def is_archive(location):
    """Return True if the file at ``location`` is an archive."""
    return get_type(location).is_archive


def load_inventory_from_toolkit_scan(project, input_location):
    """
    Create license detections, packages, dependencies, and resources
    loaded from the ScanCode-toolkit scan results located at ``input_location``.
    """
    scanned_codebase = scancode.get_virtual_codebase(project, input_location)

    # A ".." path would target a file of the server, and changes the codebase tree
    # built from the paths: the whole scan is refused, nothing is imported.
    if parent_segment_path := scancode.get_parent_segment_path(scanned_codebase):
        project.add_error(
            description=(
                f'Resource path "{parent_segment_path}" contains "..": '
                f"{Path(input_location).name} not imported."
            ),
            model="load_inventory_from_toolkit_scan",
            details={"path": parent_segment_path},
        )
        return

    scancode.create_discovered_licenses(project, scanned_codebase)
    scancode.create_discovered_packages(project, scanned_codebase)
    scancode.create_codebase_resources(project, scanned_codebase)
    scancode.create_discovered_dependencies(
        project, scanned_codebase, strip_datafile_path_root=True
    )
    scancode.load_todo_issues(project, scanned_codebase)


def load_inventory_from_scanpipe(project, scan_data, extra_data_prefix=None):
    """
    Create packages, dependencies, license detections, resources, and relations
    loaded from a ScanCode.io JSON output provided as ``scan_data``.

    An ``extra_data_prefix`` can be provided in case multiple input files are loaded
    into the same project. The prefix is usually the filename of the input.
    """
    for detection_data in scan_data.get("license_detections", []):
        pipes.update_or_create_license_detection(project, detection_data)

    for package_data in scan_data.get("packages", []):
        pipes.update_or_create_package(project, package_data)

    for resource_data in scan_data.get("files", []):
        pipes.update_or_create_resource(project, resource_data)

    for dependency_data in scan_data.get("dependencies", []):
        pipes.update_or_create_dependency(project, dependency_data)

    for relation_data in scan_data.get("relations", []):
        pipes.get_or_create_relation(project, relation_data)

    if extra_data := get_extra_data_from_scan_headers(scan_data):
        if extra_data_prefix:
            extra_data = {extra_data_prefix: extra_data}
        project.update_extra_data(extra_data)


model_to_object_maker_func = {
    DiscoveredPackage: pipes.update_or_create_package,
    DiscoveredDependency: pipes.update_or_create_dependency,
    CodebaseResource: pipes.update_or_create_resource,
    CodebaseRelation: pipes.get_or_create_relation,
}

worksheet_name_to_model = {
    "PACKAGES": DiscoveredPackage,
    "RESOURCES": CodebaseResource,
    "DEPENDENCIES": DiscoveredDependency,
    "RELATIONS": CodebaseRelation,
}


# The lists of dicts are exported as text for display, not to be parsed back.
XLSX_IGNORED_FIELDS = [*XLSX_EXCLUDE_FIELDS, "file_references", "parties"]


def get_worksheet_data(worksheet):
    """Yield the data of each non-empty row of the provided ``worksheet`` as a dict."""
    # A sparse worksheet generates every empty row up to its last row number, as wide
    # as its declared dimension or its last cell, from a few bytes of input: the
    # dimension is ignored, the rows are limited to the XLSX format maximum and to the
    # header columns, and yielded one at a time.
    worksheet.reset_dimensions()
    try:
        header = [cell.value for cell in next(worksheet.rows)]
    except StopIteration:
        return

    rows = worksheet.iter_rows(
        min_row=2, max_row=MAX_ROW, max_col=len(header), values_only=True
    )
    for row in rows:
        is_empty_row = all(value is None for value in row)
        if not is_empty_row:
            yield dict(zip(header, row))


def clean_xlsx_field_value(model_class, field_name, value):
    """Clean the ``value`` for compatibility with the database ``model_class``."""
    if value in EMPTY_VALUES or field_name in XLSX_IGNORED_FIELDS:
        return

    if field_name == "for_packages":
        return str(value).splitlines()

    elif field_name in [
        "purl",
        "for_package_uid",
        "resolved_to_package_uid",
        "datafile_path",
    ]:
        return value

    try:
        field = model_class._meta.get_field(field_name)
    except FieldDoesNotExist:
        return

    # A text such as the "1" version can be stored as a number in the cell. A date is
    # not converted, as the text it replaced in the cell is lost.
    is_text_field = isinstance(
        field, models.CharField | models.TextField | models.JSONField
    )
    if is_text_field and isinstance(value, int | float):
        value = str(value)

    if dict_key := mappings_key_by_fieldname.get(field_name):
        return [{dict_key: entry} for entry in value.splitlines()]

    elif isinstance(field, models.JSONField):
        if field.default is list:
            return value.splitlines()
        elif field.default is dict:
            return  # dict stored as JSON are not supported

    return value


def clean_xlsx_data_to_model_data(model_class, xlsx_data):
    """Clean the ``xlsx_data`` for compatibility with the database ``model_class``."""
    cleaned_data = {}

    for field_name, value in xlsx_data.items():
        cleaned_value = clean_xlsx_field_value(model_class, field_name, value)
        if cleaned_value is not None:
            cleaned_data[field_name] = cleaned_value

    return cleaned_data


def load_inventory_from_xlsx(project, input_location, extra_data_prefix=None):
    """
    Create packages, dependencies, resources, and relations loaded from XLSX file
    located at ``input_location``.

    An ``extra_data_prefix`` can be provided in case multiple input files are loaded
    into the same project. The prefix is usually the filename of the input.
    """
    workbook = openpyxl.load_workbook(input_location, read_only=True, data_only=True)

    for worksheet_name, model_class in worksheet_name_to_model.items():
        if worksheet_name not in workbook:
            continue

        worksheet_data = get_worksheet_data(worksheet=workbook[worksheet_name])
        for row_data in worksheet_data:
            object_maker_func = model_to_object_maker_func.get(model_class)
            cleaned_data = clean_xlsx_data_to_model_data(model_class, row_data)
            if cleaned_data:
                object_maker_func(project, cleaned_data)

    if "LAYERS" in workbook:
        layers_data = list(get_worksheet_data(worksheet=workbook["LAYERS"]))
        extra_data = {"layers": layers_data}
        if extra_data_prefix:
            extra_data = {extra_data_prefix: extra_data}
        project.update_extra_data(extra_data)

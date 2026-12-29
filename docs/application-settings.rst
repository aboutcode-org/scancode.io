.. _scancodeio_settings:

Application Settings
====================

ScanCode.io is configured with environment variables stored in a ``.env`` file.

The ``.env`` file is created at the root of the ScanCode.io codebase during its
installation.
You can configure your preferences using the following settings in the ``.env``
file.

.. note::
    ScanCode.io is based on the Django web framework and its settings system.
    The list of settings available in Django is documented at
    `Django Settings <https://docs.djangoproject.com/en/dev/ref/settings/>`_.

.. tip::
    Settings specific to ScanCode.io are all prefixed with ``SCANCODEIO_``.

**Restarting the services is required following any changes to .env:**

.. code-block:: bash

    docker compose restart web worker

Instance settings
-----------------

DATABASE
^^^^^^^^

The database can be configured using the following settings::

    SCANCODEIO_DB_HOST=localhost
    SCANCODEIO_DB_NAME=scancodeio
    SCANCODEIO_DB_USER=user
    SCANCODEIO_DB_PASSWORD=password
    SCANCODEIO_DB_PORT=5432

.. _scancodeio_settings_require_authentication:

SCANCODEIO_REQUIRE_AUTHENTICATION
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

By default, the ScanCode.io Web UI and REST API are available without any
authentication.

The authentication system can be enable with this settings::

    SCANCODEIO_REQUIRE_AUTHENTICATION=True

Once enabled, all the Web UI views and REST API endpoints will force the user to login
to gain access.

A management command :ref:`cli_create_user` is available to create users and
generate their API key for authentication.

See :ref:`rest_api_authentication` for details on using the ``API key``
authentication system in the REST API.

.. _scancodeio_settings_workspace_location:

SCANCODEIO_WORKSPACE_LOCATION
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

This setting defines the workspace location of a given project.
The **workspace** is the directory where **all of the project's files are stored**
, such as input, codebase, and output files::

    SCANCODEIO_WORKSPACE_LOCATION=/var/scancodeio/workspace/

It defaults to a :guilabel:`var/` directory in the local ScanCode.io codebase.

See :ref:`project_workspace` for more details.

.. _scancodeio_settings_config_dir:

SCANCODEIO_CONFIG_DIR
^^^^^^^^^^^^^^^^^^^^^

The location of the :guilabel:`.scancode/` configuration directory within the project
codebase.

Default: ``.scancode``

This directory allows to provide configuration files and customization for a ScanCode.io
project directly through the codebase files.

For example, to provide a custom attribution template to your project, add it in a
:guilabel:`.scancode/` directory located at the root of the project codebase. The
expected location of the attribution template is::

  codebase/.scancode/templates/attribution.html

See :ref:`output_files_attribution` for when this location is used.

This directory is only used when :ref:`scancodeio_settings_trust_codebase_config`
is enabled.

.. _scancodeio_settings_trust_codebase_config:

SCANCODEIO_TRUST_CODEBASE_CONFIG
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

By default, ScanCode.io only reads the ``scancode-config.yml`` and ``policies.yml``
configuration files from the project inputs, and ignores the configuration found in
the scanned codebase: the ``scancode-config.yml`` and ``policies.yml`` files of the
codebase immediate subdirectories, and the :guilabel:`.scancode/` directory.

The scanned codebase is usually third-party code, such as a downloaded package or a
supplier archive. Its configuration files would let its authors decide how it is
analyzed: for example, ignore its vulnerabilities or files, replace the license
policies, or rewrite the attribution notice.

Enable this setting only when every scanned codebase is trusted, for example when
ScanCode.io only scans your own repositories that store their configuration::

    SCANCODEIO_TRUST_CODEBASE_CONFIG=True

In all other cases, provide the configuration as a project input, in the project
settings, or with the :ref:`scancodeio_settings_policies_file` setting.

Default: ``False``

SCANCODEIO_PROCESSES
^^^^^^^^^^^^^^^^^^^^

By default, multiprocessing is enabled and configured to use an optimal number of CPUs
available on the machine. You can control the number of parallel processes available
to ScanCode.io using the SCANCODEIO_PROCESSES setting::

    SCANCODEIO_PROCESSES=4

Multiprocessing can be disabled entirely using "0"::

    SCANCODEIO_PROCESSES=0

To disable both multiprocessing and threading, use "-1"::

    SCANCODEIO_PROCESSES=-1

.. note::
    Multiprocessing and threading are disabled by default on operating system
    where the multiprocessing start method is not "fork", such as on macOS.

.. note::
    The scan of the system packages always runs in at least one separate process.

.. _scancodeio_settings_async:

SCANCODEIO_ASYNC
^^^^^^^^^^^^^^^^

When enabled, pipeline runs are **executed asynchronously**, meaning that users can
continue using the app while the pipeline are run in the background.

The ASYNC mode is **enabled by default** in the Docker setups: pipeline runs are sent
to a task queue and executed by the ``worker`` service.

To execute the pipeline runs synchronously in the web server process instead, add
the following setting to your ``.env`` file::

    SCANCODEIO_ASYNC=False

.. note::
    A synchronous pipeline run cannot be stopped.

SCANCODEIO_TASK_TIMEOUT
^^^^^^^^^^^^^^^^^^^^^^^

Maximum time allowed for a pipeline to complete.
The pipeline run will be stopped and marked as failed if that limit is reached.

The value is a string with specify unit including hour, minute, second
(e.g. "1h", "3m", "5s")::

    SCANCODEIO_TASK_TIMEOUT=24h

Default: ``24h``

SCANCODEIO_SCAN_FILE_TIMEOUT
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Maximum time allowed for a file to be analyzed when scanning a codebase.

The value unit is second and is defined as an integer::

    SCANCODEIO_SCAN_FILE_TIMEOUT=120

Default: ``120`` (2 minutes)

SCANCODEIO_SCAN_MAX_FILE_SIZE
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Maximum file size allowed for a file to be scanned when scanning a codebase.

The value unit is bytes and is defined as an integer, see the following
example of setting this at 5 MB::

    SCANCODEIO_SCAN_MAX_FILE_SIZE=5242880

Default: ``None`` (all files will be scanned)

.. _scancodeio_settings_pipelines_dirs:

SCANCODEIO_PIPELINES_DIRS
^^^^^^^^^^^^^^^^^^^^^^^^^

This setting defines any additional locations that ScanCode.io will search in
for pipelines.
It usually includes a list of comma-separated strings containing full paths
of additional pipelines directories::

    SCANCODEIO_PIPELINES_DIRS=/var/scancodeio/pipelines/,/home/user/pipelines/

.. _scancodeio_settings_policies_file:

SCANCODEIO_POLICIES_FILE
^^^^^^^^^^^^^^^^^^^^^^^^

This setting defines the location of the policies file, or ``policies.yml``.
A valid policies file is required to enable compliance-related features.

.. code-block:: yaml

    license_policies:
    -   license_key: mit
        label: Approved License
        compliance_alert: ''
    -   license_key: mpl-2.0
        label: Restricted License
        compliance_alert: warning
    -   license_key: gpl-3.0
        label: Prohibited License
        compliance_alert: error

- Licenses are referenced by the ``license_key``.
- A Policy is defined with ``label`` and ``compliance_alert``.
- The ``compliance_alert`` accepts the values listed in :ref:`policies`.

.. note::
    When the policy feature is enabled, the ``compliance_alert`` values are
    displayed in the UI and returned in all downloadable results.

.. tip::
    Check out the :ref:`tutorial_license_policies` tutorial for in-depth coverage of
    this feature.

SCANCODEIO_PAGINATE_BY
^^^^^^^^^^^^^^^^^^^^^^

The number of objects display per page for each object type can be customized with the
following setting::

    SCANCODEIO_PAGINATE_BY=project=30,error=50,resource=100,package=100,dependency=100

SCANCODEIO_REST_API_PAGE_SIZE
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A numeric value indicating the number of objects returned per page in the REST API::

    SCANCODEIO_REST_API_PAGE_SIZE=100

Default: ``50``

.. warning::
    Using a large page size may have an impact on performances.

SCANCODEIO_LOG_LEVEL
^^^^^^^^^^^^^^^^^^^^

By default, only a minimum of logging messages is displayed in the console, mostly
to provide some progress about pipeline run execution.

Default: ``INFO``

The ``DEBUG`` value can be provided to this setting to see all ScanCode.io debug
messages, including the details of each processed file, package, and dependency, to
help track down configuration issues for example.
This mode can be enabled globally through the ``.env`` file::

    SCANCODEIO_LOG_LEVEL=DEBUG

Or, in the context of running a :ref:`scanpipe command <command_line_interface>`:

.. code-block:: console

    $ docker compose exec -e SCANCODEIO_LOG_LEVEL=DEBUG web scanpipe [command]

.. _scancodeio_settings_site_url:

SCANCODEIO_SITE_URL
^^^^^^^^^^^^^^^^^^^

The base URL of the ScanCode.io application instance.
This setting is **required** to generate absolute URLs referencing objects within the
application, such as in webhook notifications.

The value should be a fully qualified URL, including the scheme (e.g., ``https://``).

Example configuration in the ``.env`` file::

    SCANCODEIO_SITE_URL=https://scancode.example.com/

Default: ``""`` (empty)

.. _scancodeio_settings_global_webhook:

SCANCODEIO_GLOBAL_WEBHOOK
^^^^^^^^^^^^^^^^^^^^^^^^^

This setting defines a **global webhook** that will be automatically added as a
``WebhookSubscription`` for each new project.

The webhook is configured as a dictionary and must include a ``target_url``.
Additional options control when the webhook is triggered and what data is included
in the payload.

Example configuration in the ``.env`` file::

    SCANCODEIO_GLOBAL_WEBHOOK=target_url=https://webhook.url,trigger_on_each_run=False,include_summary=True,include_results=False

The available options are:

- ``target_url`` (**required**): The URL where the webhook payload will be sent.
  The redirects are not followed: use the final URL, such as ``https://`` in place
  of an ``http://`` URL redirected to it.
- ``trigger_on_each_run`` (**default**: ``False``): If ``True``, the webhook is triggered
  on every pipeline run.
- ``include_summary`` (**default**: ``False``): If ``True``, a summary of the pipeline
  run results is included in the payload.
- ``include_results`` (**default**: ``False``): If ``True``, detailed scan results
  are included in the payload.

If this setting is provided, ScanCode.io will create a webhook subscription
**only for newly created projects that are not clones**.

A ``target_url`` on a private host is only reached when this host is listed in
:ref:`scancodeio_settings_allowed_private_hosts`.

Default: ``{}`` (no global webhook is set)

.. _scancodeio_settings_allowed_private_hosts:

SCANCODEIO_ALLOWED_PRIVATE_HOSTS
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

ScanCode.io only connects to public addresses for the input URLs, the git
repositories, and the webhooks: a host resolving to a private, loopback,
link-local, shared (CGNAT), reserved, or multicast address is rejected, when the
URL is entered and again at connection time.

This setting lists the private services that are allowed, such as an internal
artifact repository or the DejaCode instance receiving the webhooks, as a
comma-separated list of ``host:port`` entries, without scheme::

    SCANCODEIO_ALLOWED_PRIVATE_HOSTS=dejacode.internal:8000,artifacts.internal:8081,10.0.0.5:8080

A host matches when it is written exactly as in the URLs, case aside. Write IPv6
addresses in brackets: ``[fd00::1]:8000``. An entry without port only allows the
default ports, 80 and 443.

For DejaCode, list the host and port of its ``SITE_URL`` setting, for example
``dejacode.internal:8000`` for ``SITE_URL=http://dejacode.internal:8000``.

The host and port of the :ref:`PURLDB_URL <scancodeio_settings_purldb>` setting are
always allowed: the PurlDB scan worker sends its scan results to this service.

.. warning::
    The users of all projects can reach a listed service, with any path, through
    their input URLs and webhooks. List the most specific address: a service that
    requires authentication, rather than a reverse proxy serving several
    applications on the same host and port.

    This setting is a protection in the application. Also restrict the network
    access of the ScanCode.io web and worker services to what they need, for
    example with an outbound firewall, and enable
    :ref:`scancodeio_settings_require_authentication` so that only known users can
    create projects.

.. note::
    When a proxy is configured with the ``HTTP_PROXY`` and ``HTTPS_PROXY``
    environment variables, the connection check applies to the proxy address: list
    the proxy host when it is private. The proxy resolves the target host itself,
    so its own policy must block the private addresses.

.. note::
    For a ``docker://`` input, the registry host is checked before the image is
    fetched. The image is then fetched by skopeo, which resolves the host again and
    follows the redirects of the registry: restrict the outbound network access as
    described above.

Default: ``""`` (no private host is allowed)

TIME_ZONE
^^^^^^^^^

A string representing the time zone for the current ScanCode.io installation. By
default the ``UTC`` time zone is used::

    TIME_ZONE=Europe/Paris

.. note::
    You can view a detailed list of time zones `here.
    <https://en.wikipedia.org/wiki/List_of_tz_database_time_zones>`_

.. _scancodeio_settings_external_services:

External services (integrations)
--------------------------------

.. _scancodeio_settings_purldb:

PURLDB
^^^^^^

A public instance of **PurlDB** is accessible at https://public.purldb.io/.

Alternatively, you can deploy your own instance of PurlDB by
following the instructions provided in the documentation at
https://purldb.readthedocs.io/.

To configure your local environment, set the ``PURLDB_URL`` in your ``.env`` file::

    PURLDB_URL=https://public.purldb.io/

While using the public PurlDB instance, providing an API key is optional.
However, if authentication is enabled on your PurlDB instance, you can provide the
API key using ``PURLDB_API_KEY``::

    PURLDB_API_KEY=insert_your_api_key_here

.. note::
    Once the PurlDB is configured, a new "PurlDB" tab will be available in the
    discovered package details view.

.. _scancodeio_settings_vulnerablecode:

VULNERABLECODE
^^^^^^^^^^^^^^

You have the option to either deploy your instance of
`VulnerableCode <https://github.com/aboutcode-org/vulnerablecode/>`_
or connect to the `public instance <https://public.vulnerablecode.io/>`_.

To configure your local environment, set the ``VULNERABLECODE_URL`` in your ``.env``
file::

    VULNERABLECODE_URL=https://public.vulnerablecode.io/

When using the public VulnerableCode instance, providing an API key is optional.
However, if authentication is enabled on your VulnerableCode instance,
you can provide the API key using ``VULNERABLECODE_API_KEY``::

    VULNERABLECODE_API_KEY=insert_your_api_key_here

.. _scancodeio_settings_matchcodeio:

MATCHCODE.IO
^^^^^^^^^^^^

There is currently no public instance of MatchCode.io.

Alternatively, you can deploy your own instance of MatchCode.io by
following the instructions provided in the documentation at
https://purldb.readthedocs.io/.

To configure your local environment, set the ``MATCHCODEIO_URL`` in your ``.env`` file::

    MATCHCODEIO_URL=https://<Address to MatchCode.io host>/

If authentication is enabled on your MatchCode.io instance, you can provide the
API key using ``MATCHCODEIO_API_KEY``::

    MATCHCODEIO_API_KEY=insert_your_api_key_here

.. note::
    MatchCode.io does not report the path of a matched file in its package.
    The :ref:`pipeline_find_origins` pipeline fetches this path from PurlDB when
    :ref:`scancodeio_settings_purldb` is configured. Without it, the
    ``containment`` rule of the :ref:`origin_determination` cannot apply to the
    MatchCode.io matches.

.. _scancodeio_settings_scanoss:

SCANOSS
^^^^^^^

`SCANOSS <https://www.scanoss.com/>`_ identifies the origin of files and code
snippets. You can use the free public service, a premium service, or your own
instance.

To configure your local environment, set the ``SCANOSS_URL`` in your ``.env``
file::

    SCANOSS_URL=https://api.osskb.org

If your SCANOSS service requires authentication, you can provide the API key
using ``SCANOSS_API_KEY``::

    SCANOSS_API_KEY=insert_your_api_key_here

The latest version of the SCANOSS client is used by default. You can pin a
version using ``SCANOSS_PY_VERSION``::

    SCANOSS_PY_VERSION=1.54.2

.. note::
    The SCANOSS client is installed in a temporary environment for each scan,
    using the ``uvx`` executable, which requires access to PyPI.
    Only the file paths, checksums, sizes, and fingerprints are sent to the
    SCANOSS service, not the file contents.

.. _scancodeio_settings_federatedcode:

FEDERATEDCODE
^^^^^^^^^^^^^

FederatedCode is decentralized and federated metadata for software applications
stored in Git repositories.


To configure your local environment, set the following in your ``.env`` file::

    FEDERATEDCODE_GIT_ACCOUNT_URL=https://<Address to your git account>/

    FEDERATEDCODE_GIT_SERVICE_TOKEN=insert_your_git_api_key_here

Also provide the name and email that will be used to sign off on commits to Git repositories::

    FEDERATEDCODE_GIT_SERVICE_NAME=insert_name_here

    FEDERATEDCODE_GIT_SERVICE_EMAIL=insert_email_here

.. _scancodeio_settings_grimoirelab:

GrimoireLab
^^^^^^^^^^^^^

GrimoireLab is a platform for software development analytics and insights.

Before launching the GrimoireLab service, ensure that your GrimoireLab
instance is version 2.x and that OpenSearch is running.

See https://github.com/chaoss/grimoirelab#getting-started for more details
on the installation.

To configure your local environment, set the following in your ``.env`` file::

    GRIMOIRELAB_METRICS_EXECUTABLE="./healthycode/venv/bin/grimoirelab-metrics"
    GRIMOIRELAB_URL="http://example.com:8000"
    GRIMOIRELAB_USERNAME="username"
    GRIMOIRELAB_PASSWORD="password"
    GRIMOIRELAB_OPENSEARCH_URL="https://example.com:9200"
    GRIMOIRELAB_OPENSEARCH_INDEX="events"
    GRIMOIRELAB_OPENSEARCH_USERNAME="opensearch_username"
    GRIMOIRELAB_OPENSEARCH_PASSWORD="opensearch_password"
    GRIMOIRELAB_ECOSYSTEM="npmlargerecosystem"
    GRIMOIRELAB_PROJECT="NPMMostUsed"

The following variables configure the connection to the GrimoireLab instance:

- ``GRIMOIRELAB_METRICS_EXECUTABLE``: Path to the grimoirelab-metrics executable, See
  here for more details on how to set up
  the grimoirelab-metrics executable: https://github.com/aboutcode-org/healthycode#installation

- ``GRIMOIRELAB_URL``: URL of the GrimoireLab instance.
- ``GRIMOIRELAB_USERNAME``: Username used to authenticate with GrimoireLab.
- ``GRIMOIRELAB_PASSWORD``: Password used to authenticate with GrimoireLab.

The following variables configure the connection to OpenSearch:

- ``GRIMOIRELAB_OPENSEARCH_URL``: URL of the OpenSearch instance.
- ``GRIMOIRELAB_OPENSEARCH_INDEX``: OpenSearch index containing the GrimoireLab events.
- ``GRIMOIRELAB_OPENSEARCH_USERNAME``: Username used to authenticate with OpenSearch.
- ``GRIMOIRELAB_OPENSEARCH_PASSWORD``: Password used to authenticate with OpenSearch.

The following variables specify the GrimoireLab project where the project
data is stored:

- ``GRIMOIRELAB_ECOSYSTEM``: Ecosystem containing the project data.
- ``GRIMOIRELAB_PROJECT``: Name of the GrimoireLab project containing the project data.


.. _scancodeio_settings_fetch_authentication:

Fetch Authentication
--------------------

Several settings are available to define the credentials required to access your
private files, depending on the authentication type: Basic, Digest, Token header, etc.

.. note::
    The provided credentials are enabled for all projects on the ScanCode.io instance.

.. warning::
    Ensure that the provided ``host`` values are fully qualified, including the domain
    and subdomain.

.. _scancodeio_settings_fetch_basic_auth:

SCANCODEIO_FETCH_BASIC_AUTH
^^^^^^^^^^^^^^^^^^^^^^^^^^^

You can provide credentials for input URLs protected by Basic Authentication using
the ``host=user,password`` syntax::

    SCANCODEIO_FETCH_BASIC_AUTH="www.host1.com=user,password;www.host2.com=user,password;"

.. _scancodeio_settings_fetch_digest_auth:

SCANCODEIO_FETCH_DIGEST_AUTH
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

You can provide credentials for input URLs protected by Digest Authentication using
the ``host=user,password`` syntax::

    SCANCODEIO_FETCH_DIGEST_AUTH="www.host1.com=user,password;www.host2.com=user,password;"

.. _scancodeio_settings_fetch_headers:

SCANCODEIO_FETCH_HEADERS
^^^^^^^^^^^^^^^^^^^^^^^^

When authentication credentials can be provided through HTTP request headers, you can
use the following syntax::

    SCANCODEIO_FETCH_HEADERS="www.host1.com=Header1=value,Header2=value;"

Example for a GitHub private repository::

    SCANCODEIO_FETCH_HEADERS="raw.github.com=Authorization=token <YOUR_TOKEN>"

.. _scancodeio_settings_github_token:

SCANCODEIO_GITHUB_TOKEN
^^^^^^^^^^^^^^^^^^^^^^^

Optional GitHub personal access token used when querying the GitHub API::

    SCANCODEIO_GITHUB_TOKEN="<YOUR_GITHUB_TOKEN>"

.. _scancodeio_settings_gitlab_token:

SCANCODEIO_GITLAB_TOKEN
^^^^^^^^^^^^^^^^^^^^^^^

Optional GitLab personal access token used when querying the GitLab API::

    SCANCODEIO_GITLAB_TOKEN="<YOUR_GITLAB_TOKEN>"

.. _scancodeio_settings_netrc_location:

SCANCODEIO_NETRC_LOCATION
^^^^^^^^^^^^^^^^^^^^^^^^^

If your credentials are stored in a
`.netrc <https://everything.curl.dev/usingcurl/netrc>`_ file, you can provide its
location on disk using::

    SCANCODEIO_NETRC_LOCATION="~/.netrc"

If you are deploying ScanCode.io using Docker and you wish to use a netrc file,
you can provide it to the Docker container by moving the netrc file to
``/etc/scancodeio/.netrc`` and then updating the ``.env`` file with the line::

    SCANCODEIO_NETRC_LOCATION="/etc/scancodeio/.netrc"

.. _scancodeio_settings_skopeo_credentials:

SCANCODEIO_SKOPEO_CREDENTIALS
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

You can define the username and password for Skopeo to access containers private
registries using the ``host=user:password`` syntax::

  SCANCODEIO_SKOPEO_CREDENTIALS="host1=user:password,host2=user:password"

.. _scancodeio_settings_skopeo_authfile_location:

SCANCODEIO_SKOPEO_AUTHFILE_LOCATION
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Specify the path of the Skopeo authentication file using the following setting::

    SCANCODEIO_SKOPEO_AUTHFILE_LOCATION="/path/to/auth.json"

.. _scancodeio_settings_job_queue_and_workers:

Job Queue and Workers
---------------------

ScanCode.io leverages the RQ (Redis Queue) Python library for job queuing and background
processing with workers.

By default, it is configured to use the "redis" service in the Docker Compose stack.

For deployments where Redis is hosted on a separate system
(e.g., a cloud-based deployment or a remote Redis server),
the Redis instance used by RQ can be customized using the following settings::

    SCANCODEIO_RQ_REDIS_HOST=localhost
    SCANCODEIO_RQ_REDIS_PORT=6379
    SCANCODEIO_RQ_REDIS_DB=0
    SCANCODEIO_RQ_REDIS_USERNAME=<username>
    SCANCODEIO_RQ_REDIS_PASSWORD=<password>
    SCANCODEIO_RQ_REDIS_DEFAULT_TIMEOUT=360

To enhance security, it is recommended to enable SSL for Redis connections.
SSL is disabled by default but can be enabled with the following configuration::

    SCANCODEIO_RQ_REDIS_SSL=True

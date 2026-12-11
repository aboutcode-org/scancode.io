rule libass_detection {
    meta:
        description = "Detects libass subtitle renderer library"
        base_purl = "pkg:generic/libass"
    strings:
        // https://github.com/libass/libass/blob/e46aedea0a0d17da4c4ef49d84b94a7994664ab5/configure.ac#L1
        $version_build = /AC_INIT\(\s*\[?libass\]?,\s*\[?([0-9]+\.[0-9]+(\.[0-9]+)?)\]?\)/
        // https://github.com/libass/libass/blob/e46aedea0a0d17da4c4ef49d84b94a7994664ab5/configure.ac#L1
        $version_configure = /PACKAGE_STRING='libass ([0-9]+\.[0-9]+(\.[0-9]+)?)'/
    condition:
        $version_build or $version_configure
}

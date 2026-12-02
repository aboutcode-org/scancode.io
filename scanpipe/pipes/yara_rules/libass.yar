rule libass_detection {
    meta:
        description = "Detects libass subtitle renderer library"
        base_purl = "pkg:generic/libass"
        download_url = "https://github.com/libass/libass/tree/e46aedea0a0d17da4c4ef49d84b94a7994664ab5"
        copyright = "Copyright (C) 2006-2016 libass contributors"
        license_expression = "ISC"
        license_url = "https://github.com/libass/libass/blob/e46aedea0a0d17da4c4ef49d84b94a7994664ab5/COPYING"
    strings:
        // https://github.com/libass/libass/blob/e46aedea0a0d17da4c4ef49d84b94a7994664ab5/libass/ass.h#L27
        $version_macro = /#\s*define\s+LIBASS_VERSION\s+0x([0-9a-fA-F]+)/
        // https://github.com/libass/libass/blob/e46aedea0a0d17da4c4ef49d84b94a7994664ab5/configure.ac#L1
        $version_build = /AC_INIT\(\s*\[?libass\]?,\s*\[?([0-9]+\.[0-9]+(\.[0-9]+)?)\]?\)/
    condition:
        $version_macro or $version_build
}

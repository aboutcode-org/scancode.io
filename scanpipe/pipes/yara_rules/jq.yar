rule jq_detection {
    meta:
        description = "Detects jq lightweight and flexible command-line JSON processor"
        base_purl = "pkg:generic/jq"
        download_url = "https://github.com/jqlang/jq/tree/5c001b18d7237cce1fdba63608732163f978dd23"
        copyright = "Copyright (C) 2012 Stephen Dolan"
        license_expression = "MIT"
        license_url = "https://github.com/jqlang/jq/blob/5c001b18d7237cce1fdba63608732163f978dd23/COPYING"
    strings:
        // https://github.com/jqlang/jq/blob/5c001b18d7237cce1fdba63608732163f978dd23/src/main.c#L56
        $version_binary = /jq - commandline JSON processor \[version ([0-9]+\.[0-9]+(\.[0-9]+)?)\]/
        // https://github.com/jqlang/jq/blob/5c001b18d7237cce1fdba63608732163f978dd23/Makefile.am#L108
        $version_macro = /#\s*define\s+JQ_VERSION\s+"([0-9]+\.[0-9]+(\.[0-9]+)?)"/
    condition:
        $version_binary or $version_macro
}

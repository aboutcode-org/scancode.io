rule libcurl_detection {
    meta:
        description = "Detects libcurl multiprotocol file transfer library"
        base_purl = "pkg:generic/libcurl"
        download_url = "https://github.com/curl/curl/tree/75a2079d5c28debb2eaa848ca9430f1fe0d7844c"
        copyright = "Copyright (c) 1996 - 2024, Daniel Stenberg, <daniel@haxx.se>, and many contributors"
        license_expression = "curl"
        license_url = "https://github.com/curl/curl/blob/75a2079d5c28debb2eaa848ca9430f1fe0d7844c/COPYING"
    strings:
        // https://github.com/curl/curl/blob/75a2079d5c28debb2eaa848ca9430f1fe0d7844c/include/curl/curlver.h#L35
        $version_macro = /#define\s+LIBCURL_VERSION\s+"([0-9]+\.[0-9]+\.[0-9]+[^"]*)"/
        // https://github.com/curl/curl/blob/75a2079d5c28debb2eaa848ca9430f1fe0d7844c/lib/version.c#L234
        $version_binary = /libcurl\/([0-9]+\.[0-9]+\.[0-9]+)/
    condition:
        $version_macro or $version_binary
}

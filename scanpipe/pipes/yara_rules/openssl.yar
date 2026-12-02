rule openssl_detection {
    meta:
        description = "Detects OpenSSL cryptography library"
        base_purl = "pkg:generic/openssl"
        download_url = "https://github.com/openssl/openssl/tree/98acb6b02839c609ef5b837794e08d906d965335"
        copyright = "Copyright (c) 1998-2024 The OpenSSL Project Authors"
        license_expression = "Apache-2.0"
        license_url = "https://github.com/openssl/openssl/blob/98acb6b02839c609ef5b837794e08d906d965335/LICENSE.txt"
    strings:
        // https://github.com/openssl/openssl/blob/98acb6b02839c609ef5b837794e08d906d965335/include/openssl/opensslv.h.in#L90
        $version_macro = /#\s*define\s+OPENSSL_VERSION_TEXT\s+"OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]*)/
        // https://github.com/openssl/openssl/blob/98acb6b02839c609ef5b837794e08d906d965335/include/openssl/opensslv.h.in#L76
        $version_macro_str = /#\s*define\s+OPENSSL_VERSION_STR\s+"([0-9]+\.[0-9]+\.[0-9]+[^"]*)"/
        // https://github.com/openssl/openssl/blob/98acb6b02839c609ef5b837794e08d906d965335/crypto/cversion.c#L88
        $version_binary = /OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z]*)\s+[0-9]{1,2}\s+[A-Za-z]{3}\s+[0-9]{4}/
    condition:
        $version_macro or $version_macro_str or $version_binary
}

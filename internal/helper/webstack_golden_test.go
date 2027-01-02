// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

// goldenSites are the records whose default Nginx output must never change:
// existing servers keep byte-for-byte the config they already have.
func goldenSites() map[string]appRecord {
	php := appRecord{Name: "shop", Domain: "shop.example.com", Runtime: "php", PHPVersion: "8.4", SystemUser: "app-shop"}
	static := appRecord{Name: "site", Domain: "site.example.com", Runtime: "static", SystemUser: "app-site"}
	withSSL := func(r appRecord, s appSSL) appRecord { r.SSL = &s; return r }
	big := php
	big.PHP = &PHPSettings{MemoryMB: 512, UploadMB: 128, PostMB: 128, MaxExecutionSecs: 120, MaxInputVars: 2000, Timezone: "UTC"}
	return map[string]appRecord{
		"php":         php,
		"static":      static,
		"big":         big,
		"php-ssl":     withSSL(php, appSSL{Redirect: true, HTTP2Directive: true}),
		"php-ssl-www": withSSL(php, appSSL{WWW: true, Redirect: true, HSTS: true, HTTP2Directive: true}),
		"php-noredir": withSSL(php, appSSL{Redirect: false}),
		"static-ssl":  withSSL(static, appSSL{Redirect: true}),
	}
}

func goldenSum(r appRecord, ipv6 bool) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(siteConfig(r, ipv6))))[:16]
}

// Changed on purpose for servernest.io#327: every site server block now ends with the include
// line for the site's own rules (/etc/servernest/custom/<app>/nginx/*.conf).
var goldenHashes = map[string]string{
	"big/false":         "409f1829baacb7e5",
	"big/true":          "f1e8ed14998b0244",
	"php-ssl/false":     "e42c5418ec26de02",
	"php-ssl/true":      "6621e015f36d91c1",
	"php-ssl-www/false": "95042fbd9647f0aa",
	"php-ssl-www/true":  "cddd4eb3f65ab704",
	"php-noredir/false": "acba92ce7487e00d",
	"php-noredir/true":  "3d3ca100eda244e6",
	"static-ssl/false":  "017447bd7b7be8cd",
	"static-ssl/true":   "08e16d8367a12d28",
	"php/false":         "82400dd62c7f0fe9",
	"php/true":          "cfaf91f8d8e8b355",
	"static/false":      "1d13cc431cf85a25",
	"static/true":       "2bf91f41d09d0695",
}

func TestDefaultNginxOutputUnchanged(t *testing.T) {
	for name, r := range goldenSites() {
		for _, v6 := range []bool{false, true} {
			key := fmt.Sprintf("%s/%v", name, v6)
			if len(goldenHashes) == 0 {
				fmt.Printf("\t%q: %q,\n", key, goldenSum(r, v6))
				continue
			}
			if got := goldenSum(r, v6); got != goldenHashes[key] {
				t.Errorf("%s: the default Nginx output changed (%s, want %s)", key, got, goldenHashes[key])
			}
		}
	}
}

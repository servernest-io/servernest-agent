// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import "testing"

// Same cases as apps/api/tests/Unit/PackageVersionTest.php: what dpkg --compare-versions and rpmdev-vercmp say.
func TestComparePkgVersion(t *testing.T) {
	for _, tc := range []struct {
		rpm  bool
		a, b string
		want int
	}{
		{false, "1.0", "1.0", 0},
		{false, "1.0", "1.1", -1},
		{false, "1.10", "1.9", 1},
		{false, "1.0~rc1", "1.0", -1},
		{false, "1.0", "1.0+deb12u1", -1},
		{false, "1:1.0", "2.0", 1},
		{false, "8.3.27-1+0~20251024.62+debian12~1.gbp1a2b3c", "8.3.27-1+0~20251024.62+debian12~1.gbp1a2b3d", -1},
		{false, "8.3.26-1+0~20250925.61+debian12~1.gbp9", "8.3.27-1+0~20251024.62+debian12~1.gbp1", -1},
		{false, "3.0.17-1~deb12u2", "3.0.17-1~deb12u3", -1},
		{false, "3.0.17-1~deb12u2", "3.0.17-1", -1},
		{false, "5:7.0.15-1~deb12u4", "5:7.0.15-1~deb12u4", 0},
		{false, "1.22.1-9+deb12u2", "1.22.1-9", 1},
		{false, "1.0a", "1.0", 1},
		{false, "1.0-1", "1.0", 1},
		{false, "007", "7", 0},
		{true, "8.3.19-1.el9_6", "8.3.19-1.el9_6", 0},
		{true, "8.3.19-1.el9_5", "8.3.19-1.el9_6", -1},
		{true, "1:3.2.2-6.el9_5.1", "1:3.2.2-6.el9_5", 1},
		{true, "1:1.20.1-22.el9", "1.99-1", 1},
		{true, "2.4.62-4.el9", "2.4.62-4.el9_5", -1},
		{true, "1.0~rc1-1", "1.0-1", -1},
		{true, "1.0^git1-1", "1.0-1", 1},
		{true, "1.0^git1-1", "1.0.1-1", -1},
		{true, "1.0a-1", "1.0-1", 1},
		{true, "1.010-1", "1.9-1", 1},
		{true, "1.a-1", "1.1-1", -1},
	} {
		if got := comparePkgVersion(tc.rpm, tc.a, tc.b); got != tc.want {
			t.Errorf("comparePkgVersion(%v, %q, %q) = %d, want %d", tc.rpm, tc.a, tc.b, got, tc.want)
		}
		if got := comparePkgVersion(tc.rpm, tc.b, tc.a); got != -tc.want {
			t.Errorf("comparePkgVersion(%v, %q, %q) = %d, want %d", tc.rpm, tc.b, tc.a, got, -tc.want)
		}
	}
}

func TestUpstreamVersion(t *testing.T) {
	for in, want := range map[string]string{"1:8.3.27-1+deb12u1": "8.3.27", "8.3.27": "8.3.27", "3.2.2-6.el9_5": "3.2.2"} {
		if got := upstreamVersion(in); got != want {
			t.Errorf("upstreamVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if compareUpstream("8.3.26-1+deb12u9", "8.3.27") != -1 || compareUpstream("8.3.27-1+0~2025", "8.3.27") != 0 {
		t.Error("compareUpstream")
	}
}

// FuzzComparePkgVersion: the order is total and consistent for any input, and never panics.
func FuzzComparePkgVersion(f *testing.F) {
	f.Add("1.0~rc1", "1.0", "1.0-1")
	f.Add("1:3.2.2-6.el9_5.1", "1.0^git1-1", "")
	f.Add("~~", "^", "-")
	f.Add("00:0-", ":", "9999999999:1")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		for _, rpm := range []bool{false, true} {
			ab, ba := comparePkgVersion(rpm, a, b), comparePkgVersion(rpm, b, a)
			if ab != -ba || ab < -1 || ab > 1 {
				t.Fatalf("rpm=%v: %q vs %q = %d, reverse %d", rpm, a, b, ab, ba)
			}
			if comparePkgVersion(rpm, a, a) != 0 {
				t.Fatalf("rpm=%v: %q is not equal to itself", rpm, a)
			}
			if !rpm && ab <= 0 && comparePkgVersion(rpm, b, c) <= 0 && comparePkgVersion(rpm, a, c) > 0 {
				t.Fatalf("not transitive: %q <= %q <= %q but %q > %q", a, b, c, a, c)
			}
		}
		_ = compareUpstream(a, b)
	})
}

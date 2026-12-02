package devtunnel

import "testing"

func TestValidServerSpec(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"*:17001", true},
		{"*:7000", true},
		{"8.8.8.8:17001", true},
		{"", false},
		{"*:6379", false},
		{"*:18080", false},
		{"*:017001", false},
		{"*:", false},
		{"*:0", false},
		{"*:65536", false},
		{"1.2.3.4", false},
	} {
		if got := validServerSpec(tc.in, false); got != tc.want {
			t.Fatalf("%q: got %v want %v", tc.in, got, tc.want)
		}
	}
}

func TestPermitsWildcardServer(t *testing.T) {
	t.Parallel()
	p := policy{Server: "*:17001", Targets: []string{"192.168.10.140:5173"}}
	if !p.permits("8.8.8.8:17001", "192.168.10.140:5173") {
		t.Fatal("wildcard should allow any public IPv4 on the approved port")
	}
	if p.permits("8.8.8.8:17002", "192.168.10.140:5173") {
		t.Fatal("wrong port must be denied")
	}
	if p.permits("8.8.8.8:17001", "192.168.10.141:5173") {
		t.Fatal("unapproved target must be denied")
	}
	pinned := policy{Server: "8.8.8.8:17001", Targets: []string{"192.168.10.140:5173"}}
	if pinned.permits("1.1.1.1:17001", "192.168.10.140:5173") {
		t.Fatal("pinned server must stay exact")
	}
}

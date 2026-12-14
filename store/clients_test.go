package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestClientNames(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := st.SetClientName("192.168.1.10", "  Old name "); err != nil {
		t.Fatalf("SetClientName: %v", err)
	}
	// Renaming via the IPv4-mapped form must update the same client.
	if c, err := st.SetClientName("::ffff:192.168.1.10", "Laptop"); err != nil || c.IP != "192.168.1.10" {
		t.Fatalf("rename via mapped IP: %+v, %v", c, err)
	}
	if _, err := st.SetClientName("FE80::1%en0", "Laptop"); err != nil {
		t.Fatalf("shared name on IPv6 address: %v", err)
	}

	for _, bad := range [][2]string{
		{"not-an-ip", "x"}, {"10.0.0.1", "  "}, {"10.0.0.1", strings.Repeat("é", maxClientNameLen+1)},
	} {
		if _, err := st.SetClientName(bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetClientName(%q, %q) = %v, want ErrInvalid", bad[0], bad[1], err)
		}
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st, err = New(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()

	want := []Client{{IP: "192.168.1.10", Name: "Laptop"}, {IP: "fe80::1%en0", Name: "Laptop"}}
	if got := st.ListClients(); !slices.Equal(got, want) {
		t.Fatalf("ListClients = %+v, want %+v", got, want)
	}

	if err := st.DeleteClient("192.168.1.10"); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if err := st.DeleteClient("192.168.1.10"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second DeleteClient = %v, want ErrNotFound", err)
	}
}

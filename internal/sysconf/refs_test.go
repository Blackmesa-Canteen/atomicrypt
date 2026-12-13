package sysconf

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// sameAs reports paths in the set as the target device; "/dev/err" cannot
// be checked.
func sameAs(paths ...string) func(string) (bool, error) {
	return func(p string) (bool, error) {
		if p == "/dev/err" {
			return false, errors.New("permission denied")
		}
		for _, x := range paths {
			if p == x {
				return true, nil
			}
		}
		return false, nil
	}
}

func TestCrypttabRefs(t *testing.T) {
	data := "# comment\n" +
		"root UUID=1111 none discard\n" +
		"data /dev/disk/by-id/ata-X none nofail\n" +
		"other PARTUUID=abcd none\n" +
		"third UUID=2222 none\n"
	same := sameAs("/dev/disk/by-id/ata-X", "/dev/disk/by-uuid/2222")
	refs, problem := CrypttabRefs("/etc/crypttab", ParseCrypttab([]byte(data)), same)
	want := []Ref{{"/etc/crypttab", 3, "data /dev/disk/by-id/ata-X none nofail"}, {"/etc/crypttab", 5, "third UUID=2222 none"}}
	if problem != "" || !reflect.DeepEqual(refs, want) {
		t.Fatalf("%v %q", refs, problem)
	}
	if want[0].String() != "/etc/crypttab:3: data /dev/disk/by-id/ata-X none nofail" {
		t.Error(want[0].String())
	}

	for _, c := range []struct{ data, inProblem string }{
		{"bad 'quoted' none\n", "cannot be parsed"},
		{"x\n", "cannot be parsed"},
		{"x bare-name none\n", "unsupported device"},
		{"x ID=foo none\n", "unsupported device"},
		{"x LABEL=a\\x20b none\n", "cannot be parsed"},
		{"x LABEL=a%b none\n", "cannot resolve"},
		{"x /dev/err none\n", "permission denied"},
	} {
		_, problem := CrypttabRefs("/etc/crypttab", ParseCrypttab([]byte(c.data)), sameAs())
		if !strings.Contains(problem, c.inProblem) {
			t.Errorf("%q: problem %q, want %q", c.data, problem, c.inProblem)
		}
	}
}

func TestFstabRefs(t *testing.T) {
	data := "# /etc/fstab\n" +
		"UUID=aaaa / btrfs defaults 0 0\n" +
		"tmpfs /tmp tmpfs defaults 0 0\n" +
		"server:/export /mnt/nfs nfs defaults 0 0\n" +
		"PARTLABEL=data /data auto nofail 0 2\n" +
		"/dev/sdx /mnt auto noauto 0 0\n" +
		"\n"
	refs, problem := FstabRefs("/etc/fstab", []byte(data), sameAs("/dev/disk/by-partlabel/data", "/dev/sdx"))
	if problem != "" || len(refs) != 2 || refs[0].Num != 5 || refs[1].Num != 6 {
		t.Fatalf("%v %q", refs, problem)
	}
	for _, c := range []struct{ data, inProblem string }{
		{"LABEL=My\\040Disk /x auto 0 0\n", "escapes"},
		{"ID=x /x auto 0 0\n", "unsupported device"},
		{"/dev/err /x auto 0 0\n", "permission denied"},
	} {
		if _, problem := FstabRefs("/etc/fstab", []byte(c.data), sameAs()); !strings.Contains(problem, c.inProblem) {
			t.Errorf("%q: problem %q, want %q", c.data, problem, c.inProblem)
		}
	}
}

package sysconf

import (
	"errors"
	"strings"
	"testing"
)

const tUUID = "0b7c1d6e-1111-2222-3333-444455556666"

// target returns a Target whose Same fakes /dev/disk/by-* resolution: every
// path in same names the target, paths in errs cannot be inspected,
// anything else is another (or a missing) device.
func target(mapper string, same []string, errs ...string) Target {
	return Target{UUID: tUUID, Mapper: mapper, Same: func(p string) (bool, error) {
		for _, e := range errs {
			if p == e {
				return false, errors.New("permission denied")
			}
		}
		for _, s := range same {
			if p == s {
				return true, nil
			}
		}
		return false, nil
	}}
}

func TestParseCrypttab(t *testing.T) {
	lines := ParseCrypttab([]byte("# comment\n\n  \t\nhome UUID=x none luks\nshort\nq UUID=\"x\" none\nfive a b c d\ntwo\t/dev/sdb\n"))
	if len(lines) != 8 {
		t.Fatalf("%d lines", len(lines))
	}
	if lines[0].Entry() || lines[1].Entry() || lines[2].Entry() {
		t.Error("comment/blank lines are entries")
	}
	if l := lines[3]; l.Num != 4 || l.Name() != "home" || l.Device() != "UUID=x" || l.Key() != "none" || strings.Join(l.Options(), ",") != "luks" || l.Bad != "" {
		t.Errorf("entry %+v", l)
	}
	for _, i := range []int{4, 5, 6} {
		if lines[i].Bad == "" || !lines[i].Entry() {
			t.Errorf("line %d should be bad: %+v", i+1, lines[i])
		}
	}
	if l := lines[7]; l.Bad != "" || l.Key() != "" || l.Options() != nil {
		t.Errorf("two-field entry %+v", l)
	}
	if ParseCrypttab(nil) != nil {
		t.Error("empty file has lines")
	}
	if got := ParseCrypttab([]byte("a UUID=b")); len(got) != 1 || got[0].Raw != "a UUID=b" {
		t.Errorf("no trailing newline: %+v", got)
	}
}

func TestClassify(t *testing.T) {
	line := func(rest string) string { return "data UUID=" + tUUID + rest + "\n" }
	cases := []struct {
		name     string
		crypttab string
		t        Target
		want     Case
		wantName string
		reason   string // substring of Reason (case C)
		noNofail bool
	}{
		// Case A.
		{"empty", "", target("", nil), CaseA, "luks-" + tUUID, "", false},
		{"other disks only", "home UUID=aaaa none luks\n# data UUID=" + tUUID + " none\n", target("", nil), CaseA, "luks-" + tUUID, "", false},
		{"active mapper name", "", target("backup", nil), CaseA, "backup", "", false},
		{"path to another disk", "x /dev/sdc1 none\n", target("", []string{"/dev/sdb1"}), CaseA, "luks-" + tUUID, "", false},
		{"UUID of another disk", "x UUID=deadbeef none\n", target("", nil), CaseA, "luks-" + tUUID, "", false},

		// Case B: allowed shapes.
		{"key none, nofail", line(" none luks,nofail"), target("", nil), CaseB, "data", "", false},
		{"key dash", line(" - nofail"), target("", nil), CaseB, "data", "", false},
		{"key absent", line(""), target("", nil), CaseB, "data", "", true},
		{"uuid upper case", "data UUID=" + strings.ToUpper(tUUID) + " none nofail\n", target("", nil), CaseB, "data", "", false},
		{"every allowed option", line(" none luks,discard,nofail,headless,headless=true,x-systemd.device-timeout=10s,timeout=30"), target("", nil), CaseB, "data", "", false},
		{"missing nofail warns", line(" none luks,discard"), target("", nil), CaseB, "data", "", true},
		{"mapper equals line name", line(" none nofail"), target("data", nil), CaseB, "data", "", false},
		{"by-uuid path", "data /dev/disk/by-uuid/" + tUUID + " none nofail\n", target("", []string{"/dev/disk/by-uuid/" + tUUID}), CaseB, "data", "", false},
		{"PARTUUID resolves", "data PARTUUID=1234-ab none nofail\n", target("", []string{"/dev/disk/by-partuuid/1234-ab"}), CaseB, "data", "", false},
		{"LABEL resolves", "data LABEL=vault none nofail\n", target("", []string{"/dev/disk/by-label/vault"}), CaseB, "data", "", false},
		{"PARTLABEL resolves", "data PARTLABEL=vault none nofail\n", target("", []string{"/dev/disk/by-partlabel/vault"}), CaseB, "data", "", false},
		{"device path", "data /dev/sdb1 none nofail\n", target("", []string{"/dev/sdb1"}), CaseB, "data", "", false},

		// Case C.
		{"key file set", line(" /etc/luks-keys/data luks"), target("", nil), CaseC, "data", "key file", false},
		{"noauto", line(" none luks,noauto"), target("", nil), CaseC, "data", "noauto", false},
		{"tpm2-device", line(" none tpm2-device=auto"), target("", nil), CaseC, "data", "tpm2-device=auto", false},
		{"empty option", line(" none luks,,nofail"), target("", nil), CaseC, "data", "does not handle", false},
		{"bare timeout=", line(" none timeout="), target("", nil), CaseC, "data", "timeout=", false},
		{"two matching lines", line(" none") + "data2 /dev/sdb1 none\n", target("", []string{"/dev/sdb1"}), CaseC, "", "several", false},
		{"name clash A", "luks-" + tUUID + " UUID=other none\n", target("", nil), CaseC, "luks-" + tUUID, "already uses the name", false},
		{"name clash mapper", "backup /dev/sdc none\n", target("backup", nil), CaseC, "backup", "already uses the name", false},
		{"name clash B", line(" none") + "data UUID=other none\n", target("", nil), CaseC, "data", "also uses the name", false},
		{"mapper differs", line(" none nofail"), target("luks-other", nil), CaseC, "data", "open as", false},
		{"malformed line", "home\n", target("", nil), CaseC, "", "cannot be parsed", false},
		{"quoted line", "home UUID=\"x\" none\n", target("", nil), CaseC, "", "cannot be parsed", false},
		{"unknown tag", "x ID=abc none\n", target("", nil), CaseC, "", "cannot tell", false},
		{"relative path", "x sdb1 none\n", target("", nil), CaseC, "", "cannot tell", false},
		{"label needing escapes", "x LABEL=my/disk none\n", target("", nil), CaseC, "", "cannot tell", false},
		{"unresolvable by error", "x /dev/sdz none\n", target("", nil, "/dev/sdz"), CaseC, "", "cannot tell", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Classify(ParseCrypttab([]byte(c.crypttab)), c.t)
			if d.Case != c.want {
				t.Fatalf("case %v, want %v (reason %q)", d.Case, c.want, d.Reason)
			}
			if c.wantName != "" && d.Name != c.wantName {
				t.Errorf("name %q, want %q", d.Name, c.wantName)
			}
			switch d.Case {
			case CaseC:
				if !strings.Contains(d.Reason, c.reason) || len(d.Lines) == 0 {
					t.Errorf("reason %q (lines %d), want %q", d.Reason, len(d.Lines), c.reason)
				}
			case CaseB:
				if d.Match == nil || d.Match.Name() != d.Name || d.NoNofail != c.noNofail {
					t.Errorf("decision %+v", d)
				}
			case CaseA:
				if d.Match != nil || d.NoNofail {
					t.Errorf("decision %+v", d)
				}
			}
		})
	}
}

func TestCaseZeroValueRefuses(t *testing.T) {
	var d Decision
	if d.Case != CaseC || CaseC.String() != "C" || CaseA.String() != "A" || CaseB.String() != "B" {
		t.Fatal("the zero Decision must be case C")
	}
}

func TestCrypttabEntryAndAppend(t *testing.T) {
	entry := CrypttabEntry("luks-abc", "abc", "/etc/cryptsetup-keys.d/luks-abc.key", "2026-12-13")
	const want = "# atomicrypt 2026-12-13: key in /etc/cryptsetup-keys.d/luks-abc.key\n" +
		"luks-abc UUID=abc none nofail,headless=true\n"
	if entry != want {
		t.Fatalf("entry:\n%s", entry)
	}
	cases := []struct{ name, existing, want string }{
		{"missing or empty file", "", want},
		{"trailing newline", "home UUID=x none\n", "home UUID=x none\n" + want},
		{"no trailing newline", "home UUID=x none", "home UUID=x none\n" + want},
		{"comment only", "# hi\n", "# hi\n" + want},
	}
	for _, c := range cases {
		if got := string(AppendText([]byte(c.existing), entry)); got != c.want {
			t.Errorf("%s:\n%q\nwant\n%q", c.name, got, c.want)
		}
	}
	// The appended line itself is case B-clean for the same disk next time:
	// running again must not add a second line.
	d := Classify(ParseCrypttab(AppendText(nil, entry)), Target{UUID: "abc", Same: func(string) (bool, error) { return false, nil }})
	if d.Case != CaseB || d.Name != "luks-abc" || d.NoNofail {
		t.Fatalf("re-classified appended line: %+v", d)
	}
}

func TestFstabMountsMapper(t *testing.T) {
	data := []byte("# /dev/mapper/a /x auto\nUUID=1 / xfs defaults 0 0\n/dev/mapper/b /mnt/b auto nofail 0 2\n")
	if FstabMountsMapper(data, "a") {
		t.Error("commented line counted")
	}
	if !FstabMountsMapper(data, "b") {
		t.Error("mapper line missed")
	}
	if FstabMountsMapper(nil, "b") {
		t.Error("empty fstab")
	}
}

// FuzzParseCrypttab: parsing never panics, keeps every line, and Classify
// never yields a case other than C for anything that contains a bad line.
func FuzzParseCrypttab(f *testing.F) {
	f.Add([]byte("data UUID=" + tUUID + " none luks,nofail\n# c\n"))
	f.Add([]byte("x\n\"y\" z\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		lines := ParseCrypttab(data)
		if want := strings.Count(strings.TrimSuffix(string(data), "\n"), "\n") + 1; len(data) > 0 && len(lines) != want {
			t.Fatalf("%d lines, want %d", len(lines), want)
		}
		d := Classify(lines, target("", []string{"/dev/sdb"}))
		for _, l := range lines {
			if l.Bad != "" && d.Case != CaseC {
				t.Fatalf("bad line %q but case %v", l.Raw, d.Case)
			}
		}
	})
}

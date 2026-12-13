package platform

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
)

func TestFor(t *testing.T) {
	cases := []struct {
		name string
		f    probe.Facts
		want string
		pcrs []int
		hint string
	}{
		{"ublue", probe.Facts{Platform: "fedora-atomic", UBlue: true}, "fedora-atomic", []int{0, 7, 14}, "rpm-ostree initramfs --enable"},
		{"atomic", probe.Facts{Platform: "fedora-atomic"}, "fedora-atomic", []int{7}, "rpm-ostree initramfs --enable"},
		{"fedora", probe.Facts{Platform: "fedora"}, "fedora", []int{7}, "dracut -f"},
		{"generic", probe.Facts{Platform: "generic"}, "generic", []int{7}, "initramfs generator"},
		{"empty", probe.Facts{}, "generic", []int{7}, "initramfs generator"},
		{"ublue-nonatomic", probe.Facts{Platform: "fedora", UBlue: true}, "fedora", []int{7}, "dracut -f"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := For(c.f)
			if p.Name != c.want || !reflect.DeepEqual(p.DefaultPCRs, c.pcrs) || !strings.Contains(p.InitramfsTPM2Hint, c.hint) {
				t.Fatalf("%+v", p)
			}
		})
	}
}

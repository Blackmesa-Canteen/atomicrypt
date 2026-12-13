package probe

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/runner"
)

// lsblkTree: the system disk (nvme0n1, LUKS root open as luks-root, swap
// on zram0) and a data disk sdb with a blank partition sdb2 next to an
// unused ext4 partition sdb1. Old lsblk versions print booleans and sizes
// as strings; sdb uses that form.
const lsblkTree = `{
 "blockdevices": [
  {"name":"zram0","kname":"zram0","path":"/dev/zram0","maj:min":"251:0","type":"disk","ro":false,"size":8589934592,
   "model":null,"serial":null,"pkname":null,"mountpoints":["[SWAP]"],"fstype":"swap","pttype":null,"uuid":"z"},
  {"name":"nvme0n1","kname":"nvme0n1","path":"/dev/nvme0n1","maj:min":"259:0","type":"disk","ro":false,"size":1024209543168,
   "model":"Micron  ","serial":"22343D135DE4","pkname":null,"mountpoints":[null],"fstype":null,"pttype":"gpt","uuid":null,
   "children":[
    {"name":"nvme0n1p1","kname":"nvme0n1p1","path":"/dev/nvme0n1p1","maj:min":"259:1","type":"part","ro":false,"size":629145600,
     "model":null,"serial":null,"pkname":"nvme0n1","mountpoints":["/boot/efi"],"fstype":"vfat","pttype":"gpt","uuid":"D5E0"},
    {"name":"nvme0n1p3","kname":"nvme0n1p3","path":"/dev/nvme0n1p3","maj:min":"259:3","type":"part","ro":false,"size":1021431513088,
     "model":null,"serial":null,"pkname":"nvme0n1","mountpoints":[null],"fstype":"crypto_LUKS","pttype":"gpt","uuid":"ABCD-root",
     "children":[
      {"name":"luks-root","kname":"dm-0","path":"/dev/mapper/luks-root","maj:min":"252:0","type":"crypt","ro":false,"size":1021414735872,
       "model":null,"serial":null,"pkname":"nvme0n1p3","mountpoints":["/sysroot","/var"],"fstype":"btrfs","pttype":null,"uuid":"b"}
     ]}
   ]},
  {"name":"sdb","kname":"sdb","path":"/dev/sdb","maj:min":"8:16","type":"disk","ro":"0","size":"500107862016",
   "model":"Samsung SSD","serial":"S4EV ","pkname":null,"mountpoints":[],"fstype":null,"pttype":"gpt","uuid":null,
   "children":[
    {"name":"sdb1","kname":"sdb1","path":"/dev/sdb1","maj:min":"8:17","type":"part","ro":"0","size":"1048576",
     "model":null,"serial":null,"pkname":"sdb","mountpoints":[null],"fstype":"ext4","pttype":"gpt","uuid":"e"},
    {"name":"sdb2","kname":"sdb2","path":"/dev/sdb2","maj:min":"8:18","type":"part","ro":"1","size":"200000000",
     "model":null,"serial":null,"pkname":"sdb","mountpoints":[null],"fstype":null,"pttype":"gpt","uuid":null}
   ]}
 ]
}`

func TestParseLsblk(t *testing.T) {
	tree, err := ParseLsblk([]byte(lsblkTree))
	if err != nil {
		t.Fatal(err)
	}
	if len(tree) != 3 {
		t.Fatalf("%d roots", len(tree))
	}
	nv := tree[1]
	if nv.Model != "Micron" || nv.Serial != "22343D135DE4" || nv.Size != 1024209543168 || nv.PTType != "gpt" || nv.Mountpoints != nil {
		t.Errorf("nvme0n1 %+v", nv)
	}
	if dm := nv.Children[1].Children[0]; dm.Name != "dm-0" || dm.Type != "crypt" || !reflect.DeepEqual(dm.Mountpoints, []string{"/sysroot", "/var"}) {
		t.Errorf("mapping %+v", dm)
	}
	sdb := tree[2]
	if sdb.Size != 500107862016 || sdb.RO || sdb.Serial != "S4EV" || !sdb.Children[1].RO {
		t.Errorf("string-typed fields: %+v", sdb)
	}
	for _, bad := range []string{`{}`, `not json`, `{"blockdevices":[{"size":"big"}]}`, `{"blockdevices":[{"ro":"maybe"}]}`, `{"blockdevices":[{"size":null}]}`} {
		if _, err := ParseLsblk([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestParseWipefs(t *testing.T) {
	for in, want := range map[string][]string{
		"":                         nil,
		"{\"signatures\": [\n]}\n": nil,
		`{"signatures":[{"device":"x","offset":"0x0","type":"crypto_LUKS","uuid":"u","label":null},{"offset":"0x4000","type":null}]}`: {"crypto_LUKS at 0x0", "unknown at 0x4000"},
	} {
		got, err := ParseWipefs([]byte(in))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"garbage", `{"other":1}`} {
		if _, err := ParseWipefs([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParseBlkid(t *testing.T) {
	got, err := ParseBlkid([]byte(`/dev/sdb2: PART_ENTRY_SCHEME="gpt" PART_ENTRY_NAME="a \"q\" b" PART_ENTRY_NUMBER="2"`+"\n"), "/dev/sdb2")
	want := []string{"PART_ENTRY_SCHEME=gpt", `PART_ENTRY_NAME=a "q" b`, "PART_ENTRY_NUMBER=2"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%q, %v", got, err)
	}
	for _, bad := range []string{"/dev/other: TYPE=\"x\"", "/dev/sdb2: TYPE=\"x", "/dev/sdb2: TYPE", "/dev/sdb2: A=\"1\"\n/dev/sdb2: B=\"2\""} {
		if _, err := ParseBlkid([]byte(bad), "/dev/sdb2"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestUnescapeOctal(t *testing.T) {
	for in, want := range map[string]string{`/swap\040file`: "/swap file", `/x\\`: `/x\\`, `/a\0`: `/a\0`, "/dev/zram0": "/dev/zram0"} {
		if got := unescapeOctal(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// blockEnv is a fake system: the lsblkTree, /sys holders, /proc/swaps,
// /dev/disk/by-id and the kernel command line.
type blockEnv struct {
	rn  *runner.Fake
	fs  fstest.MapFS
	ids map[string]string // path -> PathID
}

func newBlockEnv() *blockEnv {
	e := &blockEnv{rn: runner.NewFake(), fs: fstest.MapFS{
		"proc/cmdline":                 {Data: []byte("root=/dev/mapper/luks-root rd.luks.uuid=luks-abcd-root quiet")},
		"proc/swaps":                   {Data: []byte("Filename\tType\tSize\tUsed\tPriority\n/dev/zram0  partition\t8388604\t0\t100\n/gone\\040away file 1 0 -2\n")},
		"dev/disk/by-id/wwn-0x5002":    {Data: nil},
		"dev/disk/by-id/ata-Samsung-1": {Data: nil},
		"dev/disk/by-id/nvme-Micron":   {Data: nil},
		"dev/disk/by-id/ata-Samsung-2": {Data: nil},
	}, ids: map[string]string{
		"/dev/sdb": "b:8:16", "/dev/sdb2": "b:8:18", "/dev/zram0": "b:251:0", "/dev/nvme0n1p3": "b:259:3",
		"/dev/disk/by-id/wwn-0x5002": "b:8:16", "/dev/disk/by-id/ata-Samsung-1": "b:8:16",
		"/dev/disk/by-id/nvme-Micron": "b:259:0", "/dev/disk/by-id/ata-Samsung-2": "b:8:18",
	}}
	for _, n := range []string{"zram0", "nvme0n1", "nvme0n1p1", "nvme0n1p3", "dm-0", "sdb", "sdb1", "sdb2"} {
		e.fs["sys/class/block/"+n+"/holders"] = &fstest.MapFile{Mode: fs.ModeDir}
	}
	e.fs["sys/class/block/nvme0n1p3/holders/dm-0"] = &fstest.MapFile{}
	return e
}

func (e *blockEnv) prober() BlockProber {
	return BlockProber{Runner: e.rn, FS: e.fs, ID: func(p string) (string, error) {
		if id, ok := e.ids[p]; ok {
			return id, nil
		}
		return "", fmt.Errorf("stat %s: no such file", p)
	}}
}

func (e *blockEnv) expectAll(dev string) {
	e.rn.Expect(runner.Lsblk, "-J", "-b", "-o", "NAME,KNAME,PATH,MAJ:MIN,TYPE,RO,SIZE,MODEL,SERIAL,PKNAME,MOUNTPOINTS,FSTYPE,PTTYPE,UUID").
		Returns(runner.Result{Stdout: []byte(lsblkTree)})
	e.rn.Expect(runner.Wipefs, "--no-act", "--json", dev).Returns(runner.Result{Stdout: []byte("{\"signatures\": []}\n")})
	e.rn.Expect(runner.Blkid, "--probe", dev).Returns(runner.Result{ExitCode: 2})
}

func TestDescribePartition(t *testing.T) {
	e := newBlockEnv()
	e.expectAll("/dev/sdb2")
	tg, err := e.prober().Describe(context.Background(), "/dev/sdb2")
	if err != nil {
		t.Fatal(err)
	}
	e.rn.AssertDone(t)
	if !tg.Found || tg.ID != "b:8:18" || tg.Node.Name != "sdb2" || tg.Node.Type != "part" || tg.ParentPTType != "gpt" {
		t.Fatalf("target %+v", tg)
	}
	if len(tg.Roots) != 1 || tg.Roots[0].Name != "sdb" || len(tg.Roots[0].Children) != 2 {
		t.Fatalf("roots %+v", tg.Roots)
	}
	if !reflect.DeepEqual(tg.ByID, []string{"ata-Samsung-2"}) || tg.Wipefs != nil || tg.Blkid != nil {
		t.Errorf("by-id %v wipefs %v blkid %v", tg.ByID, tg.Wipefs, tg.Blkid)
	}
}

func TestDescribeMarksUse(t *testing.T) {
	e := newBlockEnv()
	e.expectAll("/dev/nvme0n1p3")
	tg, err := e.prober().Describe(context.Background(), "/dev/nvme0n1p3")
	if err != nil {
		t.Fatal(err)
	}
	n := tg.Node
	if !n.RootLUKS || !reflect.DeepEqual(n.Holders, []string{"dm-0"}) || len(n.Children) != 1 {
		t.Fatalf("system partition %+v", n)
	}
	if !reflect.DeepEqual(tg.ByID, []string(nil)) || tg.Roots[0].Name != "nvme0n1" {
		t.Errorf("by-id %v roots %v", tg.ByID, tg.Roots)
	}

	e = newBlockEnv()
	e.expectAll("/dev/zram0")
	tg, err = e.prober().Describe(context.Background(), "/dev/zram0")
	if err != nil || !tg.Node.Swap {
		t.Fatalf("swap not marked: %+v, %v", tg.Node, err)
	}
}

func TestDescribeSignatures(t *testing.T) {
	e := newBlockEnv()
	e.rn.Expect(runner.Lsblk, "-J", "-b", "-o", lsblkColumns).Returns(runner.Result{Stdout: []byte(lsblkTree)})
	e.rn.Expect(runner.Wipefs, "--no-act", "--json", "/dev/sdb").
		Returns(runner.Result{Stdout: []byte(`{"signatures":[{"offset":"0x200","type":"gpt"}]}`)})
	e.rn.Expect(runner.Blkid, "--probe", "/dev/sdb").Returns(runner.Result{Stdout: []byte(`/dev/sdb: PTUUID="x" PTTYPE="gpt"` + "\n")})
	tg, err := e.prober().Describe(context.Background(), "/dev/sdb")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tg.Wipefs, []string{"gpt at 0x200"}) || !reflect.DeepEqual(tg.Blkid, []string{"PTUUID=x", "PTTYPE=gpt"}) ||
		!reflect.DeepEqual(tg.ByID, []string{"ata-Samsung-1", "wwn-0x5002"}) {
		t.Fatalf("%+v", tg)
	}
}

func TestDescribeNotFound(t *testing.T) {
	e := newBlockEnv()
	e.ids["/dev/loop9"] = "b:7:9"
	e.expectAll("/dev/loop9")
	tg, err := e.prober().Describe(context.Background(), "/dev/loop9")
	if err != nil || tg.Found || tg.ID != "b:7:9" {
		t.Fatalf("%+v, %v", tg, err)
	}
}

// Every check that cannot be made is an error, never "blank".
func TestDescribeErrors(t *testing.T) {
	lsblkArgs := []string{"-J", "-b", "-o", lsblkColumns}
	cases := []struct {
		name  string
		setup func(e *blockEnv)
	}{
		{"lsblk fails", func(e *blockEnv) { e.rn.Expect(runner.Lsblk, lsblkArgs...).Returns(runner.Result{ExitCode: 1}) }},
		{"lsblk garbage", func(e *blockEnv) { e.rn.Expect(runner.Lsblk, lsblkArgs...).Returns(runner.Result{Stdout: []byte("x")}) }},
		{"holders unreadable", func(e *blockEnv) {
			delete(e.fs, "sys/class/block/sdb1/holders")
			e.rn.Expect(runner.Lsblk, lsblkArgs...).Returns(runner.Result{Stdout: []byte(lsblkTree)})
		}},
		{"no /proc/swaps", func(e *blockEnv) { delete(e.fs, "proc/swaps") }},
		{"wipefs fails", func(e *blockEnv) {
			e.rn.Expect(runner.Lsblk, lsblkArgs...).Returns(runner.Result{Stdout: []byte(lsblkTree)})
			e.rn.Expect(runner.Wipefs, "--no-act", "--json", "/dev/sdb2").Returns(runner.Result{ExitCode: 1})
		}},
		{"blkid fails", func(e *blockEnv) {
			e.rn.Expect(runner.Lsblk, lsblkArgs...).Returns(runner.Result{Stdout: []byte(lsblkTree)})
			e.rn.Expect(runner.Wipefs, "--no-act", "--json", "/dev/sdb2").Returns(runner.Result{})
			e.rn.Expect(runner.Blkid, "--probe", "/dev/sdb2").Returns(runner.Result{ExitCode: 4})
		}},
		{"blkid match without tags", func(e *blockEnv) {
			e.rn.Expect(runner.Lsblk, lsblkArgs...).Returns(runner.Result{Stdout: []byte(lsblkTree)})
			e.rn.Expect(runner.Wipefs, "--no-act", "--json", "/dev/sdb2").Returns(runner.Result{})
			e.rn.Expect(runner.Blkid, "--probe", "/dev/sdb2").Returns(runner.Result{})
		}},
		{"stat fails", func(e *blockEnv) { delete(e.ids, "/dev/sdb2") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newBlockEnv()
			c.setup(e)
			if _, err := e.prober().Describe(context.Background(), "/dev/sdb2"); err == nil {
				t.Fatal("no error")
			}
		})
	}
	if _, err := newBlockEnv().prober().Describe(context.Background(), "--all"); err == nil {
		t.Error("option-like device accepted")
	}
}

func TestDescribeFakeHook(t *testing.T) {
	e := newBlockEnv()
	e.ids["/img"] = "f:1:2"
	e.rn.Expect(runner.Wipefs, "--no-act", "--json", "/img").Returns(runner.Result{})
	e.rn.Expect(runner.Blkid, "--probe", "/img").Returns(runner.Result{ExitCode: 2})
	bp := e.prober()
	bp.Fake = func(p string) (BlockDev, bool) {
		return BlockDev{Name: "img", Path: p, Type: "disk", Size: 1 << 30}, p == "/img"
	}
	tg, err := bp.Describe(context.Background(), "/img")
	if err != nil || !tg.Found || tg.Node.Path != "/img" || len(tg.Roots) != 1 {
		t.Fatalf("%+v, %v", tg, err)
	}
	e.rn.AssertDone(t) // lsblk is not consulted for the image
}

func TestPathID(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := PathID(f)
	if err != nil || !strings.HasPrefix(id, "f:") {
		t.Fatalf("%q, %v", id, err)
	}
	if _, err := PathID(f + ".missing"); err == nil {
		t.Error("missing path has an ID")
	}
}

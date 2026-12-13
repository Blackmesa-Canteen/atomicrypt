package main

import (
	"fmt"
	"strings"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

// resolveDevice returns the device to operate on: --device if given, else the
// only LUKS2 device. Several candidates are an error that lists them.
func resolveDevice(flag string, devs []probe.LUKSDevice) (string, error) {
	if flag != "" {
		if strings.HasPrefix(flag, "-") {
			return "", refused(fmt.Sprintf(ui.MsgInvalidDevice, flag))
		}
		return flag, nil
	}
	var cands []probe.LUKSDevice
	for _, d := range devs {
		if d.Version == 2 {
			cands = append(cands, d)
		}
	}
	switch len(cands) {
	case 0:
		return "", refused(ui.MsgNoLUKS2Device)
	case 1:
		return cands[0].Path, nil
	}
	var b strings.Builder
	b.WriteString(ui.MsgSeveralDevices)
	for _, d := range cands {
		b.WriteString("\n" + ui.MsgDeviceLine(d.Path, d.UUID, d.Mapper, d.IsRoot))
	}
	return "", refused(b.String())
}

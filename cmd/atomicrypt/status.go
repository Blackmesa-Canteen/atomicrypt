package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Blackmesa-Canteen/atomicrypt/internal/execute"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/luks"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/probe"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/status"
	"github.com/Blackmesa-Canteen/atomicrypt/internal/ui"
)

// statusSchema is the version of the `status --json` document.
const statusSchema = 1

func (a *app) statusCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show volumes, key slots, system facts and findings (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rep, err := a.collectStatus(cmd.Context())
			if err != nil {
				return err
			}
			if asJSON {
				return writeStatusJSON(a.stdout, rep)
			}
			a.ui.RenderStatus(rep)
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "machine-readable output (schema 1)")
	return c
}

// collectStatus gathers everything read-only: no lock, no hardening.
func (a *app) collectStatus(ctx context.Context) (status.Report, error) {
	facts, err := probe.Gather(ctx, a.rn)
	if err != nil {
		return status.Report{}, failed(err)
	}
	var devs []probe.LUKSDevice
	if a.device != "" {
		dev, err := resolveDevice(a.device, nil)
		if err != nil {
			return status.Report{}, err
		}
		d := probe.LUKSDevice{Path: dev, Version: 2}
		for _, fd := range facts.Devices {
			if fd.Path == dev {
				d = fd
			}
		}
		devs = []probe.LUKSDevice{d}
	} else {
		for _, d := range facts.Devices {
			if d.Version != 1 {
				devs = append(devs, d)
			}
		}
	}
	var vols []status.Volume
	for _, d := range devs {
		d := d
		sv := status.Volume{Device: d.Path, Root: d.IsRoot, Dev: &d}
		read, err := volumeReader(ctx, a.rn, d.Path)
		if err == nil {
			sv.Vol, err = read(ctx, d.Path)
		}
		if err != nil {
			sv.Err = err.Error()
		}
		vols = append(vols, sv)
	}
	intent, err := execute.FileJournal{Path: a.paths.journal}.Read()
	if err != nil {
		return status.Report{}, failed(err)
	}
	return status.NewReport(facts, vols, intent), nil
}

// ---- JSON schema 1 ----

type jsonDoc struct {
	Schema   int             `json:"schema"`
	Facts    jsonFacts       `json:"facts"`
	Volumes  []jsonVolume    `json:"volumes"`
	Findings []jsonFinding   `json:"findings"`
	Intent   *execute.Intent `json:"intent,omitempty"`
}

type jsonFacts struct {
	Platform          string           `json:"platform"`
	UniversalBlue     bool             `json:"ublue"`
	SystemdVersion    int              `json:"systemd_version"`
	CryptsetupVersion string           `json:"cryptsetup_version"`
	TPMPresent        string           `json:"tpm_present"`
	SecureBoot        string           `json:"secure_boot"`
	Lockout           *jsonLockout     `json:"tpm_lockout"`
	DesktopKeymap     string           `json:"desktop_keymap"`
	BootKeymap        string           `json:"boot_keymap"`
	Deployments       []jsonDeployment `json:"deployments"`
}

type jsonLockout struct {
	Counter     int  `json:"counter"`
	MaxAuthFail int  `json:"max_auth_fail"`
	InLockout   bool `json:"in_lockout"`
}

type jsonDeployment struct {
	ID             string `json:"id"`
	Booted         bool   `json:"booted"`
	Staged         bool   `json:"staged"`
	Rollback       bool   `json:"rollback"`
	Pinned         bool   `json:"pinned"`
	SystemdVersion int    `json:"systemd_version"`
	TPM2Support    string `json:"tpm2_support"`
	Keymap         string `json:"keymap"`
}

type jsonVolume struct {
	Device string     `json:"device"`
	UUID   string     `json:"uuid"`
	Root   bool       `json:"root"`
	Error  string     `json:"error,omitempty"`
	Slots  []jsonSlot `json:"slots"`
}

type jsonSlot struct {
	ID        int    `json:"id"`
	Kind      string `json:"kind"`
	Human     bool   `json:"human"`
	Token     *int   `json:"token"`
	TokenType string `json:"token_type,omitempty"`
	PIN       *bool  `json:"pin,omitempty"`
	PinFormat string `json:"pin_format,omitempty"`
	PCRs      []int  `json:"pcrs,omitempty"`
	PCRBank   string `json:"pcr_bank,omitempty"`
	Shared    bool   `json:"shared,omitempty"`
}

type jsonFinding struct {
	Code     string   `json:"code"`
	Severity string   `json:"severity"`
	Device   string   `json:"device,omitempty"`
	Params   []string `json:"params,omitempty"`
	Message  string   `json:"message"`
	Command  string   `json:"command,omitempty"`
}

func tri(t probe.Tristate) string {
	switch t {
	case probe.Yes:
		return "yes"
	case probe.No:
		return "no"
	}
	return "unknown"
}

func slotJSON(s luks.Slot) jsonSlot {
	js := jsonSlot{ID: int(s.ID), Kind: string(s.Kind), Human: s.Human(), Shared: s.Shared}
	if t := s.Token; t != nil {
		id := t.ID
		js.Token, js.TokenType = &id, t.Type
		if tp := t.TPM2; tp != nil {
			pin := tp.PIN
			js.PIN, js.PinFormat, js.PCRs, js.PCRBank = &pin, string(tp.PinFormat), tp.PCRs, tp.PCRBank
		}
	}
	return js
}

// buildStatusJSON converts a report into the schema-1 document.
func buildStatusJSON(r status.Report) jsonDoc {
	f := r.Facts
	doc := jsonDoc{
		Schema: statusSchema,
		Facts: jsonFacts{
			Platform: f.Platform, UniversalBlue: f.UBlue, SystemdVersion: f.SystemdVersion,
			CryptsetupVersion: f.CryptsetupVersion, TPMPresent: tri(f.TPMPresent), SecureBoot: tri(f.SecureBoot),
			DesktopKeymap: f.DesktopKeymap, BootKeymap: f.BootKeymap,
			Deployments: []jsonDeployment{},
		},
		Volumes:  []jsonVolume{},
		Findings: []jsonFinding{},
		Intent:   r.Intent,
	}
	if l := f.Lockout; l != nil {
		doc.Facts.Lockout = &jsonLockout{Counter: l.Counter, MaxAuthFail: l.MaxAuthFail, InLockout: l.InLockout}
	}
	for _, d := range f.Deployments {
		doc.Facts.Deployments = append(doc.Facts.Deployments, jsonDeployment{
			ID: d.ID, Booted: d.Booted, Staged: d.Staged, Rollback: d.Rollback, Pinned: d.Pinned,
			SystemdVersion: d.SystemdVersion, TPM2Support: tri(d.TPM2Support), Keymap: d.Keymap,
		})
	}
	for _, sv := range r.Volumes {
		jv := jsonVolume{Device: sv.Device, Root: sv.Root, Error: sv.Err, Slots: []jsonSlot{}}
		if sv.Vol != nil {
			jv.UUID = sv.Vol.UUID
			for _, s := range sv.Vol.Slots {
				jv.Slots = append(jv.Slots, slotJSON(s))
			}
		}
		doc.Volumes = append(doc.Volumes, jv)
	}
	for _, fd := range r.Findings {
		msg, cmd := ui.Describe(fd)
		doc.Findings = append(doc.Findings, jsonFinding{
			Code: fd.Code, Severity: string(fd.Severity), Device: fd.Device,
			Params: fd.Params, Message: msg, Command: cmd,
		})
	}
	return doc
}

func writeStatusJSON(w interface{ Write([]byte) (int, error) }, r status.Report) error {
	b, err := json.MarshalIndent(buildStatusJSON(r), "", "  ")
	if err != nil {
		return failed(err)
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

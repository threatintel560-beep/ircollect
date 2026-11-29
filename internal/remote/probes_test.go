package remote

import (
	"testing"

	"ircollect/internal/model"
)

func TestNewDeviceProbes(t *testing.T) {
	cases := []struct{ out, platform, serial, version string }{
		{"Arista DCS-7050SX3-48YC8\nHardware version: 11.01\nSerial number: JPE20123456\nSoftware image version: 4.32.2F\nArchitecture: x86_64\n",
			"arista-eos", "JPE20123456", "4.32.2F"},
		{"-----------------------------------------------------------------------------\nArubaOS-CX\n(c) Copyright 2017-2024 Hewlett Packard Enterprise Development LP\n-----------------------------------------------------------------------------\nVersion      : FL.10.13.1000\nBuild Date   : 2024-02-01 18:00:00 UTC\n",
			"aruba-aoscx", "", "FL.10.13.1000"},
		{"\tNetScaler NS14.1: Build 29.63.nc, Date: Jun 17 2024, 10:52:08   (64-bit)\n Done\n", "netscaler", "", "NS14.1: Build 29.63"},
		{"Cisco IOS XE Software, Version 17.09.04a\nProcessor board ID FDO2401X0AB\n", "cisco-iosxe", "FDO2401X0AB", "17.09.04a"},
	}
	for _, c := range cases {
		var got string
		f := &model.Fingerprint{}
		for _, p := range showVersionProbes {
			if p.match.MatchString(c.out) {
				got = p.platform
				f.Platform = p.platform
				applyFields(f, c.out)
				break
			}
		}
		if got != c.platform || f.Serial != c.serial || f.OSVersion != c.version {
			t.Errorf("%s: got platform %q serial %q version %q", c.platform, got, f.Serial, f.OSVersion)
		}
	}
	f := &model.Fingerprint{}
	applyFields(f, "                   uptime: 3w2d\n                  version: 7.15.3 (stable)\n               board-name: CCR2004-1G-12S+2XS\n")
	applyFields(f, "       routerboard: yes\n             model: CCR2004-1G-12S+2XS\n     serial-number: HE30812ABCD\n")
	if f.OSVersion != "7.15.3 (stable)" || f.Serial != "HE30812ABCD" || f.Model == "" {
		t.Errorf("mikrotik fields: %+v", f)
	}
}

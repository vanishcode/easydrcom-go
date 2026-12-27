package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigDefaultsAndOverrides(t *testing.T) {
	c, err := parseConfig([]byte(`general: {username: alice, password: test}
local: {nic: eth0}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.General.Mode != ModeEAPU31 || !c.General.AutoRedial || !c.General.AutoOnline ||
		!c.Remote.UseBroadcast || c.Remote.Port != 61440 || c.Local.UDPTimeout != 2000 || c.Local.EAPTimeout != 1000 {
		t.Error("missing defaults")
	}
	if c.EffectiveUserName() != "alice" || c.EffectivePassWord() != "test" {
		t.Error("unexpected credentials")
	}

	c, err = parseConfig([]byte(`general: {username: alice, password: test, mode: 0, auto_redial: false, auto_online: false}
local: {nic: eth0}
remote: {use_broadcast: false, mac: "02:00:00:00:00:01"}
fake: {enable: true, username: bob, password: other, mac: "02:00:00:00:00:02"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.General.AutoRedial || c.General.AutoOnline || c.Remote.MAC.String() != "02:00:00:00:00:01" ||
		c.EffectiveUserName() != "bob" || c.EffectivePassWord() != "other" || c.EffectiveMAC().String() != "02:00:00:00:00:02" {
		t.Error("overrides were not applied")
	}
}

func TestConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		mode                       int
		local, remote, extra, want string
	}{
		{-1, "", "", "", "general.mode"},
		{3, "", "", "", "general.mode"},
		{0, ", eap_timeout: 0", "", "", "local.eap_timeout"},
		{2, ", udp_timeout: -1", "", "", "local.udp_timeout"},
		{0, "", "port: 65536", "", "remote.port"},
		{1, "", "ip: '::1'", "", "remote.ip"},
		{0, "", "use_broadcast: false", "", "remote.mac"},
		{2, "", "use_broadcast: false, mac: '00:11:22:33:44:55:66:77'", "", "remote.mac"},
		{1, ", eap_timeout: 0", "use_broadcast: false", "", ""},
		{0, "", "", "fake: {enable: true, mac: '00:11:22:33:44:55:66:77'}", "fake.mac"},
		{0, "", "", "typo: true", "typo"},
		{0, "", "", "---\ngeneral: {}", "single YAML"},
	} {
		data := fmt.Sprintf("general: {username: alice, password: test, mode: %d}\nlocal: {nic: eth0%s}\nremote: {%s}\n%s", tc.mode, tc.local, tc.remote, tc.extra)
		_, err := parseConfig([]byte(data))
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: got %v", tc, err)
		}
	}
}

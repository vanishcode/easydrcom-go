package config

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"

	"github.com/vanishcode/easydrcom-go/util"
	"gopkg.in/yaml.v3"
)

const (
	ModeEAPU31 = iota
	ModeU31
	ModeEAPU62
)

// Config holds all settings for EasyDrcom.
type Config struct {
	General GeneralConfig `yaml:"general"`
	Remote  RemoteConfig  `yaml:"remote"`
	Local   LocalConfig   `yaml:"local"`
	Fake    FakeConfig    `yaml:"fake"`
}

type GeneralConfig struct {
	Mode       int    `yaml:"mode"`
	UserName   string `yaml:"username"`
	PassWord   string `yaml:"password"`
	AutoOnline bool   `yaml:"auto_online"`
	AutoRedial bool   `yaml:"auto_redial"`
}

type RemoteConfig struct {
	IP           string `yaml:"ip"`
	Port         int    `yaml:"port"`
	UseBroadcast bool   `yaml:"use_broadcast"`
	MACStr       string `yaml:"mac"`

	MAC net.HardwareAddr `yaml:"-"`
}

type LocalConfig struct {
	NIC           string `yaml:"nic"`
	HostName      string `yaml:"hostname"`
	KernelVersion string `yaml:"kernel_version"`
	EAPTimeout    int    `yaml:"eap_timeout"`
	UDPTimeout    int    `yaml:"udp_timeout"`

	IP  net.IP           `yaml:"-"`
	MAC net.HardwareAddr `yaml:"-"`
}

type FakeConfig struct {
	Enable   bool   `yaml:"enable"`
	MACStr   string `yaml:"mac"`
	UserName string `yaml:"username"`
	PassWord string `yaml:"password"`

	MAC net.HardwareAddr `yaml:"-"`
}

// LoadConfig reads a YAML config file and returns a Config with defaults applied.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	c, err := parseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	c.Local.MAC, c.Local.IP, err = util.GetNICAddrs(c.Local.NIC)
	if err != nil {
		return nil, fmt.Errorf("NIC info: %w", err)
	}
	return c, nil
}

func parseConfig(data []byte) (*Config, error) {
	c := &Config{
		General: GeneralConfig{
			AutoOnline: true,
			AutoRedial: true,
		},
		Remote: RemoteConfig{
			IP:           "172.25.8.4",
			Port:         61440,
			UseBroadcast: true,
		},
		Local: LocalConfig{
			HostName:      "EasyDrcom for HITwh",
			KernelVersion: "v0.9",
			EAPTimeout:    1000,
			UDPTimeout:    2000,
		},
	}

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(c); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return nil, fmt.Errorf("expected a single YAML document")
	}

	if c.General.Mode < ModeEAPU31 || c.General.Mode > ModeEAPU62 {
		return nil, fmt.Errorf("general.mode must be 0, 1 or 2")
	}
	if c.General.UserName == "" {
		return nil, fmt.Errorf("general.username is required")
	}
	if c.General.PassWord == "" {
		return nil, fmt.Errorf("general.password is required")
	}
	if c.Local.NIC == "" {
		return nil, fmt.Errorf("local.nic is required")
	}

	if addr, err := netip.ParseAddr(c.Remote.IP); err != nil || !addr.Is4() || addr.IsUnspecified() {
		return nil, fmt.Errorf("remote.ip must be a gateway IPv4 address")
	}
	if c.Remote.Port < 1 || c.Remote.Port > 65535 {
		return nil, fmt.Errorf("remote.port must be between 1 and 65535")
	}
	if c.Local.UDPTimeout <= 0 || c.Local.UDPTimeout > 1<<31-1 {
		return nil, fmt.Errorf("local.udp_timeout must be between 1 and 2147483647 ms")
	}
	if c.General.Mode != ModeU31 {
		if c.Local.EAPTimeout <= 0 || c.Local.EAPTimeout > 1<<31-1 {
			return nil, fmt.Errorf("local.eap_timeout must be between 1 and 2147483647 ms")
		}
		if !c.Remote.UseBroadcast {
			mac, err := parseMAC("remote.mac", c.Remote.MACStr)
			if err != nil {
				return nil, err
			}
			c.Remote.MAC = mac
		}
	}
	if c.Fake.Enable {
		mac, err := parseMAC("fake.mac", c.Fake.MACStr)
		if err != nil {
			return nil, err
		}
		c.Fake.MAC = mac
		if c.Fake.UserName == "" {
			return nil, fmt.Errorf("fake.username is required when fake.enable is true")
		}
		if c.Fake.PassWord == "" {
			return nil, fmt.Errorf("fake.password is required when fake.enable is true")
		}
	}
	return c, nil
}

func parseMAC(field, value string) (net.HardwareAddr, error) {
	mac, err := net.ParseMAC(value)
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("%s must be a 6-byte Ethernet address", field)
	}
	return mac, nil
}

// EffectiveMAC returns the MAC to use for DrCOM auth (fake if enabled).
func (c *Config) EffectiveMAC() net.HardwareAddr {
	if c.Fake.Enable {
		return c.Fake.MAC
	}
	return c.Local.MAC
}

// EffectiveUserName returns the username to use for auth (fake if enabled).
func (c *Config) EffectiveUserName() string {
	if c.Fake.Enable {
		return c.Fake.UserName
	}
	return c.General.UserName
}

// EffectivePassWord returns the password to use for auth (fake if enabled).
func (c *Config) EffectivePassWord() string {
	if c.Fake.Enable {
		return c.Fake.PassWord
	}
	return c.General.PassWord
}

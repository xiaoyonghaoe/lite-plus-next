package install

import (
	"strings"
	"testing"
)

func TestSystemdSandboxAndNonRootFirewallUnit(t *testing.T) {
	p := Params{
		Endpoint:     "wss://panel.example.com/api/agent/ws",
		Token:        "tok-123",
		DataDir:      "/opt/lite-plus-agent",
		EnableL7Logs: true,
	}
	unit := RenderSystemdUnit(p)
	required := []string{
		"User=lite-agent",
		"Group=lite-agent",
		"SupplementaryGroups=adm systemd-journal",
		"AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
		"CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE",
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
		"ReadWritePaths=/opt/lite-plus-agent",
		"ProtectHome=true",
		"PrivateTmp=true",
		"Environment=GODEBUG=disablethp=1",
		"Environment=GOGC=50",
	}
	for _, needle := range required {
		if !strings.Contains(unit, needle) {
			t.Fatalf("missing required systemd directive %q in:\n%s", needle, unit)
		}
	}
	if strings.Contains(unit, "CF_API_TOKEN") {
		t.Fatal("agent systemd unit must never reference CF_API_TOKEN")
	}

	fwUnit := RenderFirewallBootUnit(p)
	for _, needle := range []string{
		"User=lite-agent",
		"Group=lite-agent",
		"AmbientCapabilities=CAP_NET_ADMIN",
		"/opt/lite-plus-agent/firewall-boot.nft",
	} {
		if !strings.Contains(fwUnit, needle) {
			t.Fatalf("missing required firewall unit directive %q in:\n%s", needle, fwUnit)
		}
	}
}

func TestAppendixA3TuningAndMultiPlatformInstallers(t *testing.T) {
	if ComputeSysctlBufMax(512) != 8388608 {
		t.Fatalf("expected 8 MiB for <=700 MiB")
	}
	if ComputeSysctlBufMax(1024) != 16777216 {
		t.Fatalf("expected 16 MiB for 701..1536 MiB")
	}
	if ComputeSysctlBufMax(4096) != 33554432 {
		t.Fatalf("expected 32 MiB for >1536 MiB")
	}

	conf := RenderLinuxSysctlConf(1024)
	for _, want := range []string{
		"net.core.default_qdisc = fq",
		"net.ipv4.tcp_congestion_control = bbr",
		"net.core.rmem_max = 16777216",
		"-net.mptcp.enabled = 0",
		"vm.swappiness = 10",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing sysctl %q in:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "tcp_fastopen") {
		t.Fatal("sysctl config MUST NOT modify tcp_fastopen (Appendix A.3)")
	}

	tuning := RenderLinuxTuningScript()
	for _, want := range []string{"SystemMaxUse=50M", "RuntimeMaxUse=20M", "fallocate -l 1G /swapfile", "zzz-lite-plus-tuning.conf"} {
		if !strings.Contains(tuning, want) {
			t.Fatalf("missing tuning directive %q", want)
		}
	}
	if strings.Contains(tuning, "tcp_fastopen") && !strings.Contains(tuning, "never touches tcp_fastopen") {
		t.Fatal("tuning script must not modify tcp_fastopen")
	}

	p := Params{Endpoint: "wss://panel.example.com/api/agent/ws", Token: "tok-xyz"}
	if !strings.Contains(RenderLinuxInstallScript(p), "lite-plus-firewall.service") {
		t.Fatal("linux install script missing firewall boot service")
	}
	if !strings.Contains(RenderOpenWrtScript(p), "USE_PROCD=1") {
		t.Fatal("openwrt script missing procd")
	}
	if !strings.Contains(RenderMacOSInstallScript(p), "LaunchDaemons") {
		t.Fatal("macos script missing launchd plist")
	}
	if !strings.Contains(RenderWindowsInstallScript(p), "sc.exe create") {
		t.Fatal("windows script missing sc.exe service creation")
	}
	docker := RenderDockerCompose(p)
	for _, want := range []string{"cap_drop:", "NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "no-new-privileges:true"} {
		if !strings.Contains(docker, want) {
			t.Fatalf("docker compose missing %q", want)
		}
	}
}

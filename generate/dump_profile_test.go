package generate_test

import (
	"encoding/json"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/opencontainers/runtime-tools/generate"
	"github.com/opencontainers/runtime-tools/generate/seccomp"

	"github.com/sebdah/goldie/v2"
)

func createGenerator() (generate.Generator, error) {
	var os = "linux"
	return generate.New(os)
}

func assertProfile(t *testing.T, goldenFilename string, profile *specs.LinuxSeccomp) {
	bytes, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		t.Error(err)
	}

	goldie := goldie.New(t)
	goldie.Assert(t, goldenFilename, bytes)
}

func TestDefaultProfile(t *testing.T) {
	generator, err := createGenerator()
	if err != nil {
		t.Error(err)
	}
	var profile = seccomp.VariantProfile(generator.Config, "amd64", []string{})
	assertProfile(t, "default.json", profile)
}

func TestSysAdminProfile(t *testing.T) {
	generator, err := createGenerator()
	if err != nil {
		t.Error(err)
	}
	generator.AddProcessCapability("CAP_SYS_ADMIN")
	var profile = seccomp.VariantProfile(generator.Config, "amd64", []string{})
	assertProfile(t, "sys_admin.json", profile)
}

func TestBubblewrapProfile(t *testing.T) {
	generator, err := createGenerator()
	if err != nil {
		t.Error(err)
	}
	generator.AddProcessCapability("CAP_SYS_ADMIN")

	var extraSyscalls = []string{"pivot_root"}
	var profile = seccomp.VariantProfile(generator.Config, "amd64", extraSyscalls)

	assertProfile(t, "bubblewrap-profile.json", profile)
}

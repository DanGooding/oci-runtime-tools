package generate_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"
	"github.com/opencontainers/runtime-tools/generate"
	"github.com/opencontainers/runtime-tools/generate/seccomp"
)

func createGenerator() (generate.Generator, error) {
	var os = "linux"
	return generate.New(os)
}

func writeProfile(profile *specs.LinuxSeccomp, filename string) error {
	bytes, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return err
	}

	err = os.WriteFile(filename, bytes, 0644)
	return err
}

func TestDefaultProfile(t *testing.T) {
	generator, err := createGenerator()
	if err != nil {
		t.Error(err)
	}
	var profile = seccomp.DefaultProfile(generator.Config)
	err = writeProfile(profile, "default.json")
	if err != nil {
		t.Error(err)
	}
}

func TestSysAdminProfile(t *testing.T) {
	generator, err := createGenerator()
	if err != nil {
		t.Error(err)
	}
	generator.AddProcessCapability("CAP_SYS_ADMIN")
	var profile = seccomp.DefaultProfile(generator.Config)
	err = writeProfile(profile, "sys_admin.json")
	if err != nil {
		t.Error(err)
	}
}

func TestBubblewrapProfile(t *testing.T) {
	generator, err := createGenerator()
	if err != nil {
		t.Error(err)
	}
	generator.AddProcessCapability("CAP_SYS_ADMIN")

	var extraSyscalls = []string{"pivot_root"}
	var profile = seccomp.VariantProfile(generator.Config, specs.ArchAARCH64, extraSyscalls)
	err = writeProfile(profile, "bubblewrap-profile.json")
	if err != nil {
		t.Error(err)
	}
}

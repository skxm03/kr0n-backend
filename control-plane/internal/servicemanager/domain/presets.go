package domain

import "github.com/skxm03/kr0n-backend/control-plane/pkg/presets"

// PresetCategory classifies application presets by workload archetype.
type PresetCategory = presets.Category

const (
	PresetCategoryAuto      = presets.CategoryAuto
	PresetCategoryFrontend  = presets.CategoryFrontend
	PresetCategoryFullstack = presets.CategoryFullstack
	PresetCategoryBackend   = presets.CategoryBackend
	PresetCategoryContainer = presets.CategoryContainer
	PresetCategoryStatic    = presets.CategoryStatic
)

// PresetSpec defines a Railpack-aligned application preset and its suggested default build settings.
// When a project's build setting override toggle is OFF (false), Railpack auto-detection / preset defaults apply.
// When an override toggle is ON (true), the user's explicit value (including empty string "") overrides the step.
type PresetSpec = presets.Spec

// ListPresets returns a copy of the supported application preset catalog.
func ListPresets() []PresetSpec {
	return presets.List()
}

// LookupPreset returns the PresetSpec for id (case-insensitive, supporting aliases).
func LookupPreset(id string) (PresetSpec, bool) {
	return presets.Lookup(id)
}

// EffectiveBuildSettings represents the resolved build commands and output directory
// after applying the on/off override toggles over the preset defaults.
type EffectiveBuildSettings struct {
	InstallCommand  string
	BuildCommand    string
	RunCommand      string
	OutputDirectory string
}

// ResolveEffectiveBuildSettings computes the effective install command, build command,
// run command, and output directory for a project.
//   - If an override toggle is TRUE: the user's exact stored string is returned (even if "" to skip the step).
//   - If an override toggle is FALSE: the preset's default string is returned.
func ResolveEffectiveBuildSettings(presetID string, bs BuildSettings) EffectiveBuildSettings {
	spec, _ := presets.Lookup(presetID)

	eff := EffectiveBuildSettings{
		InstallCommand:  spec.DefaultInstallCommand,
		BuildCommand:    spec.DefaultBuildCommand,
		RunCommand:      spec.DefaultRunCommand,
		OutputDirectory: spec.DefaultOutputDirectory,
	}
	if bs.InstallCommandOverride {
		eff.InstallCommand = bs.InstallCommand
	}
	if bs.BuildCommandOverride {
		eff.BuildCommand = bs.BuildCommand
	}
	if bs.RunCommandOverride {
		eff.RunCommand = bs.RunCommand
	}
	if bs.OutputDirectoryOverride {
		eff.OutputDirectory = bs.OutputDirectory
	}
	return eff
}

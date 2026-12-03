package presets

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Category classifies application presets by workload archetype.
type Category string

const (
	CategoryAuto      Category = "auto"
	CategoryFrontend  Category = "frontend"
	CategoryFullstack Category = "fullstack"
	CategoryBackend   Category = "backend"
	CategoryContainer Category = "container"
	CategoryStatic    Category = "static"
)

// Spec defines a Railpack-aligned application preset and its default build settings.
type Spec struct {
	ID                     string
	DisplayName            string
	RailpackProvider       string
	Category               Category
	DefaultInstallCommand  string
	DefaultBuildCommand    string
	DefaultRunCommand      string
	DefaultOutputDirectory string
}

// PackageManager identifies a JavaScript package manager detected via lockfiles.
type PackageManager string

const (
	PackageManagerNPM  PackageManager = "npm"
	PackageManagerPNPM PackageManager = "pnpm"
	PackageManagerYarn PackageManager = "yarn"
	PackageManagerBun  PackageManager = "bun"
)

// DetectionResult contains the detected framework identifier and suggested build commands.
type DetectionResult struct {
	Framework                string // "nextjs" | "vite" | "golang" | "other"
	SuggestedInstallCommand  string
	SuggestedBuildCommand    string
	SuggestedRunCommand      string
	SuggestedOutputDirectory string
}

var catalog = []Spec{
	{
		ID:                     "nextjs",
		DisplayName:            "Next.js",
		RailpackProvider:       "node",
		Category:               CategoryFullstack,
		DefaultInstallCommand:  "npm install",
		DefaultBuildCommand:    "npm run build",
		DefaultRunCommand:      "npm start",
		DefaultOutputDirectory: ".next",
	},
	{
		ID:                     "vite",
		DisplayName:            "Vite",
		RailpackProvider:       "node",
		Category:               CategoryFrontend,
		DefaultInstallCommand:  "npm install",
		DefaultBuildCommand:    "npm run build",
		DefaultRunCommand:      "npm run preview",
		DefaultOutputDirectory: "dist",
	},
	{
		ID:                     "golang",
		DisplayName:            "Go",
		RailpackProvider:       "golang",
		Category:               CategoryBackend,
		DefaultInstallCommand:  "go mod download",
		DefaultBuildCommand:    "go build -o out/app ./...",
		DefaultRunCommand:      "./out/app",
		DefaultOutputDirectory: "out",
	},
	{
		ID:                     "other",
		DisplayName:            "Other",
		RailpackProvider:       "custom",
		Category:               CategoryAuto,
		DefaultInstallCommand:  "",
		DefaultBuildCommand:    "",
		DefaultRunCommand:      "",
		DefaultOutputDirectory: "",
	},
}

var index = func() map[string]Spec {
	m := make(map[string]Spec, len(catalog)+3)
	for _, p := range catalog {
		m[p.ID] = p
	}
	if golangSpec, ok := m["golang"]; ok {
		m["go"] = golangSpec
	}
	if otherSpec, ok := m["other"]; ok {
		m["auto"] = otherSpec
		m["custom"] = otherSpec
	}
	return m
}()

// List returns a copy of the canonical application preset catalog.
func List() []Spec {
	out := make([]Spec, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns the canonical Spec for id (case-insensitive, supporting aliases).
func Lookup(id string) (Spec, bool) {
	normalized := strings.ToLower(strings.TrimSpace(id))
	p, ok := index[normalized]
	return p, ok
}

// DetectPresetFromFiles inspects manifest filenames inside a directory and returns
// "nextjs", "vite", "golang", or "other".
func DetectPresetFromFiles(files []string) string {
	return DetectFramework(files, nil).Framework
}

// DetectFramework inspects manifest filenames and optionally package.json content to identify
// Next.js, Vite, Go, or Other along with package-manager-tailored build commands.
func DetectFramework(files []string, fetchPackageJSON func() ([]byte, error)) DetectionResult {
	if len(files) == 0 {
		return detectionFromSpec(index["other"])
	}

	fileSet := make(map[string]bool, len(files))
	for _, f := range files {
		fileSet[strings.ToLower(f)] = true
	}

	if hasGoFiles(fileSet) {
		return detectionFromSpec(index["golang"])
	}

	pm := detectPackageManager(fileSet)

	if hasNextJSConfig(fileSet) {
		return resultForNodeFramework("nextjs", pm)
	}
	if hasViteConfig(fileSet) {
		return resultForNodeFramework("vite", pm)
	}

	if fileSet["package.json"] && fetchPackageJSON != nil {
		if fw := detectNodeFrameworkFromPackageJSON(fetchPackageJSON); fw != "" {
			return resultForNodeFramework(fw, pm)
		}
	}

	if fileSet["index.html"] && fileSet["package.json"] {
		return resultForNodeFramework("vite", pm)
	}

	return detectionFromSpec(index["other"])
}

func hasGoFiles(fileSet map[string]bool) bool {
	if fileSet["go.mod"] || fileSet["go.sum"] {
		return true
	}
	for f := range fileSet {
		if strings.HasSuffix(f, ".go") {
			return true
		}
	}
	return false
}

func hasNextJSConfig(fileSet map[string]bool) bool {
	return fileSet["next.config.js"] || fileSet["next.config.mjs"] || fileSet["next.config.ts"]
}

func hasViteConfig(fileSet map[string]bool) bool {
	return fileSet["vite.config.js"] || fileSet["vite.config.ts"] || fileSet["vite.config.mjs"] || fileSet["vite.config.cjs"]
}

type packageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
	Scripts         map[string]string `json:"scripts"`
}

func detectNodeFrameworkFromPackageJSON(fetch func() ([]byte, error)) string {
	data, err := fetch()
	if err != nil || len(data) == 0 {
		return ""
	}
	var pkg packageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		return ""
	}
	if _, ok := pkg.Dependencies["next"]; ok {
		return "nextjs"
	}
	if _, ok := pkg.DevDependencies["next"]; ok {
		return "nextjs"
	}
	if _, ok := pkg.Dependencies["vite"]; ok {
		return "vite"
	}
	if _, ok := pkg.DevDependencies["vite"]; ok {
		return "vite"
	}
	for _, cmd := range pkg.Scripts {
		lower := strings.ToLower(cmd)
		if strings.Contains(lower, "next ") || strings.HasPrefix(lower, "next") {
			return "nextjs"
		}
		if strings.Contains(lower, "vite ") || strings.HasPrefix(lower, "vite") {
			return "vite"
		}
	}
	return ""
}

func detectPackageManager(fileSet map[string]bool) PackageManager {
	switch {
	case fileSet["pnpm-lock.yaml"]:
		return PackageManagerPNPM
	case fileSet["yarn.lock"]:
		return PackageManagerYarn
	case fileSet["bun.lockb"] || fileSet["bun.lock"]:
		return PackageManagerBun
	default:
		return PackageManagerNPM
	}
}

func detectionFromSpec(spec Spec) DetectionResult {
	return DetectionResult{
		Framework:                spec.ID,
		SuggestedInstallCommand:  spec.DefaultInstallCommand,
		SuggestedBuildCommand:    spec.DefaultBuildCommand,
		SuggestedRunCommand:      spec.DefaultRunCommand,
		SuggestedOutputDirectory: spec.DefaultOutputDirectory,
	}
}

func resultForNodeFramework(frameworkID string, pm PackageManager) DetectionResult {
	spec := index[frameworkID]
	if pm == PackageManagerNPM {
		return detectionFromSpec(spec)
	}

	buildCmd := fmt.Sprintf("%s run build", pm)
	if pm == PackageManagerYarn {
		buildCmd = "yarn build"
	}

	var runCmd string
	switch frameworkID {
	case "nextjs":
		runCmd = fmt.Sprintf("%s start", pm)
	case "vite":
		if pm == PackageManagerYarn {
			runCmd = "yarn preview"
		} else {
			runCmd = fmt.Sprintf("%s run preview", pm)
		}
	}

	return DetectionResult{
		Framework:                spec.ID,
		SuggestedInstallCommand:  fmt.Sprintf("%s install", pm),
		SuggestedBuildCommand:    buildCmd,
		SuggestedRunCommand:      runCmd,
		SuggestedOutputDirectory: spec.DefaultOutputDirectory,
	}
}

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
	Framework                string // "nextjs" | "vite" | "nodejs" | "django" | "fastapi" | "python" | "golang" | "other"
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
		ID:                     "nodejs",
		DisplayName:            "Node.js",
		RailpackProvider:       "node",
		Category:               CategoryBackend,
		DefaultInstallCommand:  "npm install",
		DefaultBuildCommand:    "",
		DefaultRunCommand:      "npm start",
		DefaultOutputDirectory: "",
	},
	{
		ID:                     "django",
		DisplayName:            "Django",
		RailpackProvider:       "python",
		Category:               CategoryFullstack,
		DefaultInstallCommand:  "pip install -r requirements.txt",
		DefaultBuildCommand:    "python manage.py collectstatic --noinput",
		DefaultRunCommand:      "gunicorn app.wsgi:application",
		DefaultOutputDirectory: "",
	},
	{
		ID:                     "fastapi",
		DisplayName:            "FastAPI",
		RailpackProvider:       "python",
		Category:               CategoryBackend,
		DefaultInstallCommand:  "pip install -r requirements.txt",
		DefaultBuildCommand:    "",
		DefaultRunCommand:      "uvicorn main:app --host 0.0.0.0 --port 8000",
		DefaultOutputDirectory: "",
	},
	{
		ID:                     "python",
		DisplayName:            "Python",
		RailpackProvider:       "python",
		Category:               CategoryBackend,
		DefaultInstallCommand:  "pip install -r requirements.txt",
		DefaultBuildCommand:    "",
		DefaultRunCommand:      "python main.py",
		DefaultOutputDirectory: "",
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
	m := make(map[string]Spec, len(catalog)+5)
	for _, p := range catalog {
		m[p.ID] = p
	}
	if nodeSpec, ok := m["nodejs"]; ok {
		m["node"] = nodeSpec
	}
	if pySpec, ok := m["python"]; ok {
		m["py"] = pySpec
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
// the detected preset ID (e.g. "nextjs", "vite", "nodejs", "django", "python", "golang", or "other").
func DetectPresetFromFiles(files []string) string {
	return DetectFramework(files, nil).Framework
}

// DetectFramework inspects manifest filenames and optionally manifest file contents to identify
// Go, Node.js (Next.js, Vite, generic), Python (Django, FastAPI, generic), or Other.
func DetectFramework(files []string, fetchFile func(filename string) ([]byte, error)) DetectionResult {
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

	if fileSet["package.json"] {
		if fetchFile != nil {
			if fw := detectNodeFrameworkFromPackageJSON(func() ([]byte, error) { return fetchFile("package.json") }); fw != "" {
				return resultForNodeFramework(fw, pm)
			}
		}
		if fileSet["index.html"] {
			return resultForNodeFramework("vite", pm)
		}
		return resultForNodeFramework("nodejs", pm)
	}

	if hasPythonFiles(fileSet) {
		if fileSet["manage.py"] {
			return resultForPythonFramework("django", fileSet)
		}
		if fetchFile != nil {
			if fw := detectPythonFrameworkFromManifests(fileSet, fetchFile); fw != "" {
				return resultForPythonFramework(fw, fileSet)
			}
		}
		return resultForPythonFramework("python", fileSet)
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

func hasPythonFiles(fileSet map[string]bool) bool {
	if fileSet["pyproject.toml"] || fileSet["requirements.txt"] || fileSet["setup.py"] ||
		fileSet["pipfile"] || fileSet["poetry.lock"] || fileSet["uv.lock"] || fileSet["manage.py"] {
		return true
	}
	for f := range fileSet {
		if strings.HasSuffix(f, ".py") {
			return true
		}
	}
	return false
}

func detectPythonFrameworkFromManifests(fileSet map[string]bool, fetchFile func(string) ([]byte, error)) string {
	for _, manifest := range []string{"requirements.txt", "pyproject.toml", "pipfile"} {
		if !fileSet[manifest] {
			continue
		}
		data, err := fetchFile(manifest)
		if err != nil || len(data) == 0 {
			continue
		}
		content := strings.ToLower(string(data))
		if hasPythonDep(content, "django") {
			return "django"
		}
		if hasPythonDep(content, "fastapi") {
			return "fastapi"
		}
	}
	return ""
}

func hasPythonDep(content, dep string) bool {
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
	}
	for offset := 0; offset < len(content); {
		idx := strings.Index(content[offset:], dep)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(dep)
		beforeOK := start == 0 || !isIdent(content[start-1])
		afterOK := end == len(content) || !isIdent(content[end])
		if beforeOK && afterOK {
			return true
		}
		offset = end
	}
	return false
}

func resultForPythonFramework(frameworkID string, fileSet map[string]bool) DetectionResult {
	res := detectionFromSpec(index[frameworkID])
	switch {
	case fileSet["uv.lock"]:
		res.SuggestedInstallCommand = "uv sync"
	case fileSet["poetry.lock"]:
		res.SuggestedInstallCommand = "poetry install"
	case fileSet["pyproject.toml"] && !fileSet["requirements.txt"]:
		res.SuggestedInstallCommand = "pip install ."
	}
	return res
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
	case "nodejs":
		buildCmd = ""
		runCmd = fmt.Sprintf("%s start", pm)
	}

	return DetectionResult{
		Framework:                spec.ID,
		SuggestedInstallCommand:  fmt.Sprintf("%s install", pm),
		SuggestedBuildCommand:    buildCmd,
		SuggestedRunCommand:      runCmd,
		SuggestedOutputDirectory: spec.DefaultOutputDirectory,
	}
}

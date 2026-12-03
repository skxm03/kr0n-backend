package presets_test

import (
	"testing"

	"github.com/skxm03/kr0n-backend/control-plane/pkg/presets"
)

func TestCatalogAndAliases(t *testing.T) {
	list := presets.List()
	if len(list) != 4 {
		t.Fatalf("expected 4 presets, got %d", len(list))
	}

	goSpec, ok := presets.Lookup("go")
	if !ok || goSpec.ID != "golang" {
		t.Fatalf("expected 'go' alias to resolve to golang, got %+v ok=%v", goSpec, ok)
	}
	autoSpec, ok := presets.Lookup("auto")
	if !ok || autoSpec.ID != "other" {
		t.Fatalf("expected 'auto' alias to resolve to other, got %+v ok=%v", autoSpec, ok)
	}
}

func TestDetectPresetFromFiles(t *testing.T) {
	cases := []struct {
		name     string
		files    []string
		expected string
	}{
		{"empty", []string{}, "other"},
		{"no strategy", []string{"banner.png", "README.md"}, "other"},
		{"nextjs config", []string{"next.config.mjs", "package.json"}, "nextjs"},
		{"vite config", []string{"vite.config.ts", "package.json"}, "vite"},
		{"go module", []string{"go.mod", "main.go"}, "golang"},
		{"plain node", []string{"package.json", "index.js"}, "other"},
		{"static html", []string{"index.html", "style.css"}, "other"},
		{"vite html+pkg", []string{"index.html", "package.json"}, "vite"},
	}

	for _, tc := range cases {
		if got := presets.DetectPresetFromFiles(tc.files); got != tc.expected {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.expected)
		}
	}
}

func TestDetectFramework_LockfilesAndDeepPackageJSON(t *testing.T) {
	pnpmNext := presets.DetectFramework([]string{"next.config.ts", "package.json", "pnpm-lock.yaml"}, nil)
	if pnpmNext.Framework != "nextjs" || pnpmNext.SuggestedInstallCommand != "pnpm install" || pnpmNext.SuggestedBuildCommand != "pnpm run build" || pnpmNext.SuggestedRunCommand != "pnpm start" || pnpmNext.SuggestedOutputDirectory != ".next" {
		t.Fatalf("unexpected pnpm nextjs result: %+v", pnpmNext)
	}

	yarnVite := presets.DetectFramework([]string{"vite.config.js", "package.json", "yarn.lock"}, nil)
	if yarnVite.Framework != "vite" || yarnVite.SuggestedInstallCommand != "yarn install" || yarnVite.SuggestedBuildCommand != "yarn build" || yarnVite.SuggestedRunCommand != "yarn preview" {
		t.Fatalf("unexpected yarn vite result: %+v", yarnVite)
	}

	bunVite := presets.DetectFramework([]string{"vite.config.mjs", "package.json", "bun.lockb"}, nil)
	if bunVite.Framework != "vite" || bunVite.SuggestedInstallCommand != "bun install" || bunVite.SuggestedRunCommand != "bun run preview" {
		t.Fatalf("unexpected bun vite result: %+v", bunVite)
	}

	goRes := presets.DetectFramework([]string{"go.mod", "main.go"}, nil)
	if goRes.Framework != "golang" || goRes.SuggestedInstallCommand != "go mod download" || goRes.SuggestedBuildCommand != "go build -o out/app ./..." || goRes.SuggestedRunCommand != "./out/app" {
		t.Fatalf("unexpected golang result: %+v", goRes)
	}

	deepNext := presets.DetectFramework([]string{"package.json"}, func() ([]byte, error) {
		return []byte(`{"dependencies": {"next": "^14.0.0"}}`), nil
	})
	if deepNext.Framework != "nextjs" || deepNext.SuggestedInstallCommand != "npm install" || deepNext.SuggestedRunCommand != "npm start" {
		t.Fatalf("unexpected deep nextjs result: %+v", deepNext)
	}

	deepViteScript := presets.DetectFramework([]string{"package.json"}, func() ([]byte, error) {
		return []byte(`{"scripts": {"build": "vite build"}}`), nil
	})
	if deepViteScript.Framework != "vite" || deepViteScript.SuggestedOutputDirectory != "dist" {
		t.Fatalf("unexpected deep vite script result: %+v", deepViteScript)
	}
}

package presets_test

import (
	"testing"

	"github.com/skxm03/kr0n-backend/control-plane/pkg/presets"
)

func TestCatalogAndAliases(t *testing.T) {
	list := presets.List()
	if len(list) != 8 {
		t.Fatalf("expected 8 presets, got %d", len(list))
	}

	aliases := map[string]string{
		"go":   "golang",
		"node": "nodejs",
		"py":   "python",
		"auto": "other",
	}
	for alias, wantID := range aliases {
		spec, ok := presets.Lookup(alias)
		if !ok || spec.ID != wantID {
			t.Fatalf("expected %q alias to resolve to %q, got %+v ok=%v", alias, wantID, spec, ok)
		}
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
		{"plain node", []string{"package.json", "index.js"}, "nodejs"},
		{"django manage.py", []string{"manage.py", "requirements.txt"}, "django"},
		{"plain python", []string{"requirements.txt", "main.py"}, "python"},
		{"pyproject only", []string{"pyproject.toml"}, "python"},
		{"static html", []string{"index.html", "style.css"}, "other"},
		{"vite html+pkg", []string{"index.html", "package.json"}, "vite"},
	}

	for _, tc := range cases {
		if got := presets.DetectPresetFromFiles(tc.files); got != tc.expected {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.expected)
		}
	}
}

func TestDetectFramework_LockfilesAndDeepManifests(t *testing.T) {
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

	pnpmNode := presets.DetectFramework([]string{"package.json", "pnpm-lock.yaml", "server.js"}, nil)
	if pnpmNode.Framework != "nodejs" || pnpmNode.SuggestedInstallCommand != "pnpm install" || pnpmNode.SuggestedBuildCommand != "" || pnpmNode.SuggestedRunCommand != "pnpm start" {
		t.Fatalf("unexpected pnpm nodejs result: %+v", pnpmNode)
	}

	goRes := presets.DetectFramework([]string{"go.mod", "main.go"}, nil)
	if goRes.Framework != "golang" || goRes.SuggestedInstallCommand != "go mod download" || goRes.SuggestedBuildCommand != "go build -o out/app ./..." || goRes.SuggestedRunCommand != "./out/app" {
		t.Fatalf("unexpected golang result: %+v", goRes)
	}

	deepNext := presets.DetectFramework([]string{"package.json"}, func(name string) ([]byte, error) {
		return []byte(`{"dependencies": {"next": "^14.0.0"}}`), nil
	})
	if deepNext.Framework != "nextjs" || deepNext.SuggestedInstallCommand != "npm install" || deepNext.SuggestedRunCommand != "npm start" {
		t.Fatalf("unexpected deep nextjs result: %+v", deepNext)
	}

	deepViteScript := presets.DetectFramework([]string{"package.json"}, func(name string) ([]byte, error) {
		return []byte(`{"scripts": {"build": "vite build"}}`), nil
	})
	if deepViteScript.Framework != "vite" || deepViteScript.SuggestedOutputDirectory != "dist" {
		t.Fatalf("unexpected deep vite script result: %+v", deepViteScript)
	}

	fastAPI := presets.DetectFramework([]string{"requirements.txt", "main.py"}, func(name string) ([]byte, error) {
		if name == "requirements.txt" {
			return []byte("fastapi==0.115.0\nuvicorn[standard]>=0.30\n"), nil
		}
		return nil, nil
	})
	if fastAPI.Framework != "fastapi" || fastAPI.SuggestedInstallCommand != "pip install -r requirements.txt" || fastAPI.SuggestedRunCommand != "uvicorn main:app --host 0.0.0.0 --port 8000" {
		t.Fatalf("unexpected fastapi result: %+v", fastAPI)
	}

	djangoPyproject := presets.DetectFramework([]string{"pyproject.toml", "uv.lock"}, func(name string) ([]byte, error) {
		if name == "pyproject.toml" {
			return []byte("[project]\ndependencies = [\"Django>=5.0\"]\n"), nil
		}
		return nil, nil
	})
	if djangoPyproject.Framework != "django" || djangoPyproject.SuggestedInstallCommand != "uv sync" || djangoPyproject.SuggestedBuildCommand != "python manage.py collectstatic --noinput" {
		t.Fatalf("unexpected django uv result: %+v", djangoPyproject)
	}

	poetryPython := presets.DetectFramework([]string{"pyproject.toml", "poetry.lock", "app.py"}, func(name string) ([]byte, error) {
		return []byte("[tool.poetry.dependencies]\npython = \"^3.12\"\nmy-fastapi-plugin = \"1.0\"\n"), nil
	})
	if poetryPython.Framework != "python" || poetryPython.SuggestedInstallCommand != "poetry install" {
		t.Fatalf("unexpected poetry python result: %+v", poetryPython)
	}
}

package pgwire

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const rootModulePath = "github.com/WillBeebe/pgwire"

var expectedPackages = []string{
	"github.com/WillBeebe/pgwire",
	"github.com/WillBeebe/pgwire/auth",
	"github.com/WillBeebe/pgwire/auth/internal/fariauth",
	"github.com/WillBeebe/pgwire/cas",
	"github.com/WillBeebe/pgwire/cas/internal/faricas",
	"github.com/WillBeebe/pgwire/cas/mem",
	"github.com/WillBeebe/pgwire/cas/pg",
	"github.com/WillBeebe/pgwire/cas/rpc",
	"github.com/WillBeebe/pgwire/cas/wal",
	"github.com/WillBeebe/pgwire/cmd/casd",
	"github.com/WillBeebe/pgwire/driver",
	"github.com/WillBeebe/pgwire/driver/internal/faridriver",
	"github.com/WillBeebe/pgwire/oids",
	"github.com/WillBeebe/pgwire/oids/internal/farioids",
	"github.com/WillBeebe/pgwire/wire",
	"github.com/WillBeebe/pgwire/wire/internal/fariwire",
}

func runGoCommand(args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("go", args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("go %s failed (%w): %s", strings.Join(args, " "), err, msg)
	}
	return stdout.String(), nil
}

func validateModuleList(output string) error {
	trimmed := strings.TrimSpace(output)
	if trimmed != rootModulePath {
		return fmt.Errorf("go list -m all = %q, want %q", trimmed, rootModulePath)
	}
	return nil
}

func validateGoMod(content string) error {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	var foundModule string
	for i, raw := range strings.Split(normalized, "\n") {
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		switch {
		case fields[0] == "require" || strings.HasPrefix(fields[0], "require("):
			return fmt.Errorf("go.mod line %d contains disallowed require directive: %q", i+1, raw)
		case fields[0] == "module":
			if len(fields) != 2 {
				return fmt.Errorf("go.mod line %d has malformed module directive: %q", i+1, raw)
			}
			foundModule = fields[1]
		}
	}
	if foundModule != rootModulePath {
		return fmt.Errorf("go.mod module = %q, want %q", foundModule, rootModulePath)
	}
	return nil
}

func validatePackageList(output string, want []string) error {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	var got []string
	for _, raw := range strings.Split(strings.TrimSpace(normalized), "\n") {
		pkg := strings.TrimSpace(raw)
		if pkg != "" {
			got = append(got, pkg)
		}
	}
	slices.Sort(got)
	wantSorted := slices.Clone(want)
	slices.Sort(wantSorted)
	if !slices.Equal(got, wantSorted) {
		return fmt.Errorf("go list ./... = %v, want %v", got, wantSorted)
	}
	return nil
}

func parseStdlibSet(output string) map[string]bool {
	stdlib := make(map[string]bool)
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		pkg := strings.TrimSpace(line)
		if pkg != "" {
			stdlib[pkg] = true
		}
	}
	return stdlib
}

func isInternalModulePkg(pkg string) bool {
	return pkg == rootModulePath || strings.HasPrefix(pkg, rootModulePath+"/")
}

func isAllowedImport(pkg string, stdlib map[string]bool) bool {
	if isInternalModulePkg(pkg) {
		return true
	}
	if strings.HasPrefix(pkg, "internal/") || strings.HasPrefix(pkg, "vendor/") {
		return false
	}
	return stdlib[pkg]
}

func validatePackageImportsOutput(output string, expected []string, stdlib map[string]bool) error {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	trimmed := strings.TrimSpace(normalized)
	if trimmed == "" {
		return fmt.Errorf("go list imports output is empty")
	}

	seen := make(map[string]bool, len(expected))
	var disallowed []string
	for _, raw := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		pkg, importList, ok := strings.Cut(line, "\t")
		if !ok {
			return fmt.Errorf("unexpected go list imports line %q: expected <pkg>\\t[<imports>]", line)
		}
		pkg = strings.TrimSpace(pkg)
		importList = strings.TrimSpace(importList)
		if !strings.HasPrefix(importList, "[") || !strings.HasSuffix(importList, "]") {
			return fmt.Errorf("unexpected imports slice for %s: %q", pkg, importList)
		}
		seen[pkg] = true
		inner := strings.TrimSpace(importList[1 : len(importList)-1])
		if inner == "" {
			continue
		}
		for _, imp := range strings.Fields(inner) {
			if !isAllowedImport(imp, stdlib) {
				disallowed = append(disallowed, fmt.Sprintf("%s -> %s", pkg, imp))
			}
		}
	}
	for _, wantPkg := range expected {
		if !seen[wantPkg] {
			return fmt.Errorf("missing expected package %s in go list output", wantPkg)
		}
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("package count mismatch: got %d packages, want %d", len(seen), len(expected))
	}
	if len(disallowed) > 0 {
		return fmt.Errorf("disallowed external or non-stdlib imports: %v", disallowed)
	}
	return nil
}

func validateNonStdlibDeps(output string) error {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	var disallowed []string
	for _, raw := range strings.Split(normalized, "\n") {
		pkg := strings.TrimSpace(raw)
		if pkg == "" {
			continue
		}
		if !isInternalModulePkg(pkg) {
			disallowed = append(disallowed, pkg)
		}
	}
	if len(disallowed) > 0 {
		return fmt.Errorf("non-stdlib external transitive deps found: %v", disallowed)
	}
	return nil
}

func TestZeroExternalDependencies(t *testing.T) {
	out, err := runGoCommand("list", "-m", "all")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateModuleList(out); err != nil {
		t.Fatal(err)
	}
}

func TestGoModAndNoGoSum(t *testing.T) {
	goModOut, err := runGoCommand("env", "GOMOD")
	if err != nil {
		t.Fatal(err)
	}
	goModPath := strings.TrimSpace(goModOut)
	if filepath.Base(goModPath) != "go.mod" {
		t.Fatalf("go env GOMOD = %q, want path ending in go.mod", goModPath)
	}
	data, err := os.ReadFile(goModPath)
	if err != nil {
		t.Fatalf("read %s: %v", goModPath, err)
	}
	if err := validateGoMod(string(data)); err != nil {
		t.Fatal(err)
	}

	goSumPath := filepath.Join(filepath.Dir(goModPath), "go.sum")
	if _, err := os.Stat(goSumPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no go.sum at %s, stat err = %v", goSumPath, err)
	}
}

func TestStdlibOrInternalImportsOnly(t *testing.T) {
	pkgOut, err := runGoCommand("list", "-f", "{{.ImportPath}}", "./...")
	if err != nil {
		t.Fatal(err)
	}
	if err := validatePackageList(pkgOut, expectedPackages); err != nil {
		t.Fatal(err)
	}

	stdOut, err := runGoCommand("list", "std")
	if err != nil {
		t.Fatal(err)
	}
	stdlib := parseStdlibSet(stdOut)
	if !stdlib["testing"] || !stdlib["os/exec"] {
		t.Fatalf("unexpected go list std output: missing core stdlib packages")
	}

	for _, tc := range []struct {
		name string
		tmpl string
	}{
		{name: "Imports", tmpl: "{{.ImportPath}}\t{{.Imports}}"},
		{name: "TestImports", tmpl: "{{.ImportPath}}\t{{.TestImports}}"},
		{name: "XTestImports", tmpl: "{{.ImportPath}}\t{{.XTestImports}}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runGoCommand("list", "-f", tc.tmpl, "./...")
			if err != nil {
				t.Fatal(err)
			}
			if err := validatePackageImportsOutput(out, expectedPackages, stdlib); err != nil {
				t.Fatal(err)
			}
		})
	}

	depsOut, err := runGoCommand("list", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "-deps", "./...")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateNonStdlibDeps(depsOut); err != nil {
		t.Fatal(err)
	}
}

func TestBuildAllPackages(t *testing.T) {
	if _, err := runGoCommand("build", "./..."); err != nil {
		t.Fatal(err)
	}
}

func TestDependencyValidators(t *testing.T) {
	moduleCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "exact_root_module", input: "github.com/WillBeebe/pgwire\n", wantErr: false},
		{name: "external_module_present", input: "github.com/WillBeebe/pgwire\ngithub.com/jackc/pgx/v5 v5.0.0\n", wantErr: true},
		{name: "wrong_module_path", input: "github.com/example/other\n", wantErr: true},
		{name: "empty_output", input: "   \n", wantErr: true},
	}
	for _, tc := range moduleCases {
		t.Run("module/"+tc.name, func(t *testing.T) {
			err := validateModuleList(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateModuleList(%q) err = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
		})
	}

	goModCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "clean_zero_deps_with_comment",
			input:   "// Zero external require directives\nmodule github.com/WillBeebe/pgwire\n\ngo 1.26.0\n",
			wantErr: false,
		},
		{
			name:    "single_require",
			input:   "module github.com/WillBeebe/pgwire\n\nrequire github.com/foo/bar v1.2.3\n",
			wantErr: true,
		},
		{
			name:    "block_require",
			input:   "module github.com/WillBeebe/pgwire\n\nrequire (\n\tgithub.com/foo/bar v1.2.3\n)\n",
			wantErr: true,
		},
		{
			name:    "compact_require_paren",
			input:   "module github.com/WillBeebe/pgwire\n\nrequire(\n)\n",
			wantErr: true,
		},
		{
			name:    "wrong_module",
			input:   "module github.com/example/other\n\ngo 1.26.0\n",
			wantErr: true,
		},
	}
	for _, tc := range goModCases {
		t.Run("gomod/"+tc.name, func(t *testing.T) {
			err := validateGoMod(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateGoMod err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}

	pkgCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "exact_all_11",
			input:   strings.Join(expectedPackages, "\n") + "\n",
			wantErr: false,
		},
		{
			name:    "missing_package",
			input:   strings.Join(expectedPackages[:10], "\n") + "\n",
			wantErr: true,
		},
		{
			name:    "extra_package",
			input:   strings.Join(expectedPackages, "\n") + "\ngithub.com/WillBeebe/pgwire/extra\n",
			wantErr: true,
		},
	}
	for _, tc := range pkgCases {
		t.Run("pkgs/"+tc.name, func(t *testing.T) {
			err := validatePackageList(tc.input, expectedPackages)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validatePackageList err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}

	stdlib := map[string]bool{
		"bytes":        true,
		"context":      true,
		"fmt":          true,
		"internal/abi": true,
		"os/exec":      true,
		"testing":      true,
		"unsafe":       true,
	}
	subsetPkgs := []string{"github.com/WillBeebe/pgwire", "github.com/WillBeebe/pgwire/wire"}

	importCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "empty_and_allowed_imports",
			input:   "github.com/WillBeebe/pgwire\t[]\ngithub.com/WillBeebe/pgwire/wire\t[bytes context github.com/WillBeebe/pgwire github.com/WillBeebe/pgwire/wire unsafe]\n",
			wantErr: false,
		},
		{
			name:    "third_party_import",
			input:   "github.com/WillBeebe/pgwire\t[fmt github.com/jackc/pgx/v5]\ngithub.com/WillBeebe/pgwire/wire\t[fmt]\n",
			wantErr: true,
		},
		{
			name:    "module_prefix_spoof",
			input:   "github.com/WillBeebe/pgwire\t[github.com/WillBeebe/pgwirex/wire]\ngithub.com/WillBeebe/pgwire/wire\t[fmt]\n",
			wantErr: true,
		},
		{
			name:    "cgo_import_rejected",
			input:   "github.com/WillBeebe/pgwire\t[C fmt]\ngithub.com/WillBeebe/pgwire/wire\t[fmt]\n",
			wantErr: true,
		},
		{
			name:    "internal_stdlib_rejected",
			input:   "github.com/WillBeebe/pgwire\t[internal/abi]\ngithub.com/WillBeebe/pgwire/wire\t[fmt]\n",
			wantErr: true,
		},
		{
			name:    "missing_expected_package",
			input:   "github.com/WillBeebe/pgwire\t[fmt]\n",
			wantErr: true,
		},
		{
			name:    "malformed_unbracketed_line",
			input:   "github.com/WillBeebe/pgwire\tfmt\n",
			wantErr: true,
		},
		{
			name:    "empty_output",
			input:   "",
			wantErr: true,
		},
	}
	for _, tc := range importCases {
		t.Run("imports/"+tc.name, func(t *testing.T) {
			err := validatePackageImportsOutput(tc.input, subsetPkgs, stdlib)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validatePackageImportsOutput(%q) err = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
		})
	}

	depsCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "internal_only", input: "github.com/WillBeebe/pgwire\ngithub.com/WillBeebe/pgwire/wire\n", wantErr: false},
		{name: "external_dep", input: "github.com/WillBeebe/pgwire\ngithub.com/jackc/pgx/v5\n", wantErr: true},
	}
	for _, tc := range depsCases {
		t.Run("deps/"+tc.name, func(t *testing.T) {
			err := validateNonStdlibDeps(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateNonStdlibDeps err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

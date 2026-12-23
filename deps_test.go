package pgwire

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

const rootModulePath = "github.com/WillBeebe/pgwire"

func runGoList(args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("go", args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("go %s failed (%w): %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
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

func isAllowedImport(pkg string, stdlib map[string]bool) bool {
	if pkg == rootModulePath || strings.HasPrefix(pkg, rootModulePath+"/") {
		return true
	}
	if strings.HasPrefix(pkg, "internal/") || strings.HasPrefix(pkg, "vendor/") {
		return false
	}
	return stdlib[pkg]
}

func validateImportsOutput(output string, stdlib map[string]bool) error {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	trimmed := strings.TrimSpace(normalized)
	if trimmed == "" {
		return fmt.Errorf("go list imports output is empty")
	}

	var disallowed []string
	for _, raw := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "[") || !strings.HasSuffix(line, "]") {
			return fmt.Errorf("unexpected go list imports line %q: expected bracketed slice", line)
		}
		inner := strings.TrimSpace(line[1 : len(line)-1])
		if inner == "" {
			continue
		}
		for _, imp := range strings.Fields(inner) {
			if !isAllowedImport(imp, stdlib) {
				disallowed = append(disallowed, imp)
			}
		}
	}
	if len(disallowed) > 0 {
		return fmt.Errorf("disallowed external or non-stdlib imports: %v", disallowed)
	}
	return nil
}

func TestZeroExternalDependencies(t *testing.T) {
	out, err := runGoList("list", "-m", "all")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateModuleList(out); err != nil {
		t.Fatal(err)
	}
}

func TestStdlibOrInternalImportsOnly(t *testing.T) {
	stdOut, err := runGoList("list", "std")
	if err != nil {
		t.Fatal(err)
	}
	stdlib := parseStdlibSet(stdOut)
	if !stdlib["testing"] || !stdlib["os/exec"] {
		t.Fatalf("unexpected go list std output: missing core stdlib packages")
	}

	for _, tmpl := range []string{"{{.Imports}}", "{{.TestImports}}", "{{.XTestImports}}"} {
		t.Run(tmpl, func(t *testing.T) {
			out, err := runGoList("list", "-f", tmpl, "./...")
			if err != nil {
				t.Fatal(err)
			}
			if err := validateImportsOutput(out, stdlib); err != nil {
				t.Fatal(err)
			}
		})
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

	stdlib := map[string]bool{
		"bytes":        true,
		"context":      true,
		"fmt":          true,
		"internal/abi": true,
		"os/exec":      true,
		"testing":      true,
		"unsafe":       true,
	}

	importCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "empty_and_allowed_imports",
			input:   "[]\n[bytes context github.com/WillBeebe/pgwire github.com/WillBeebe/pgwire/wire unsafe]\n",
			wantErr: false,
		},
		{
			name:    "third_party_import",
			input:   "[fmt github.com/jackc/pgx/v5]\n",
			wantErr: true,
		},
		{
			name:    "module_prefix_spoof",
			input:   "[github.com/WillBeebe/pgwirex/wire]\n",
			wantErr: true,
		},
		{
			name:    "cgo_import_rejected",
			input:   "[C fmt]\n",
			wantErr: true,
		},
		{
			name:    "internal_stdlib_rejected",
			input:   "[internal/abi]\n",
			wantErr: true,
		},
		{
			name:    "malformed_unbracketed_line",
			input:   "fmt\n",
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
			err := validateImportsOutput(tc.input, stdlib)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateImportsOutput(%q) err = %v, wantErr = %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

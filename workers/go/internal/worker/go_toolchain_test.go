package worker

import (
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNewerGoCommandDiagnosticComparesLanguageVersions(t *testing.T) {
	for _, test := range []struct {
		goCommand, worker string
		reported          bool
	}{
		{"go1.28.0", "go1.27.5", true},
		{"go1.28rc1", "go1.27.5", true},
		{"go2.0.0", "go1.27.5", true},
		{"go1.27.6", "go1.27.5", false},
		{"go1.27.5", "go1.27.5", false},
		{"go1.26.12", "go1.27.5", false},
		{"", "go1.27.5", false},
		{"devel go1.29-abcdef", "go1.27.5", false},
		{"go1.28.0", "devel go1.28-abcdef", false},
	} {
		diagnostic := newerGoCommandDiagnostic(test.goCommand, test.worker)
		if (diagnostic != nil) != test.reported {
			t.Errorf("newerGoCommandDiagnostic(%q, %q) = %+v, want reported=%t", test.goCommand, test.worker, diagnostic, test.reported)
			continue
		}
		if diagnostic == nil {
			continue
		}
		if diagnostic.Code != "go_toolchain_newer_than_worker" || !strings.Contains(diagnostic.Message, test.goCommand) || !strings.Contains(diagnostic.Message, test.worker) {
			t.Errorf("diagnostic does not name both toolchains: %+v", diagnostic)
		}
	}
}

func TestScanReportsANewerGoCommandOnlyForAnIncompleteLoad(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Go command wrapper is a shell script")
	}
	goCommand, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the Go command is unavailable")
	}
	binary := t.TempDir()
	script := "#!/bin/sh\n[ \"$1 $2\" = 'env GOVERSION' ] && { echo go9.99.0; exit 0; }\nexec '" + goCommand + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(binary, "go"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binary)
	complete := map[string]string{"go.mod": "module example.com/a\n\ngo 1.26\n", "a.go": "package a\n"}
	incomplete := map[string]string{
		"a/go.mod": "module example.com/a\n\ngo 1.26\n", "a/a.go": "package a\n\nvar value int = \"\"\n",
		"b/go.mod": "module example.com/b\n\ngo 1.26\n", "b/b.go": "package b\n\nvar value int = \"\"\n",
	}
	for name, test := range map[string]struct {
		files map[string]string
		want  int
	}{
		"complete load":    {complete, 0},
		"no module":        {map[string]string{"a.go": "package a\n"}, 0},
		"incomplete loads": {incomplete, 1},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for path, content := range test.files {
				writeTestFile(t, filepath.Join(root, filepath.FromSlash(path)), content)
			}
			result, err := Scan(root)
			if err != nil {
				t.Fatal(err)
			}
			reported := 0
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "go_toolchain_newer_than_worker" {
					reported++
				}
			}
			if reported != test.want {
				t.Fatalf("got %d newer-toolchain diagnostics, want %d: %+v", reported, test.want, result.Diagnostics)
			}
		})
	}
}

func TestGoCommandVersionDoesNotWaitForAChildHoldingTheOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Go command wrapper is a shell script")
	}
	binary := t.TempDir()
	if err := os.WriteFile(filepath.Join(binary, "go"), []byte("#!/bin/sh\n/bin/sleep 20 &\necho go9.99.0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binary)
	started := time.Now()
	if got := goCommandVersion(t.TempDir()); got != "" {
		t.Errorf("goCommandVersion = %q, want no version from output that never closed", got)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Errorf("goCommandVersion returned after %s", elapsed)
	}
}

// The standard library of a new Go release can use syntax an older go/types
// rejects, which costs every importing module its typed graph.
func TestScanTypesStandardLibraryImports(t *testing.T) {
	calls := completeScanCalls(t, "1.26", "package main\n\nimport \"fmt\"\n\nfunc value() int { return 1 }\n\nfunc main() { fmt.Println(value()) }\n")
	if calls != 2 {
		t.Fatalf("got %d calls edges, want main to value and fmt.Println", calls)
	}
}

func TestScanTypesGenericMethods(t *testing.T) {
	if version.Compare(goCommandVersion(t.TempDir()), "go1.27") < 0 {
		t.Skip("the Go command on PATH predates generic methods")
	}
	calls := completeScanCalls(t, "1.27", "package main\n\ntype box struct{}\n\nfunc (box) pick[T any](value T) T { return value }\n\nfunc main() { _ = box{}.pick(1) }\n")
	if calls != 1 {
		t.Fatalf("got %d calls edges, want main to box.pick", calls)
	}
}

// completeScanCalls scans one main package, requires a complete typed load,
// and counts its calls edges.
func completeScanCalls(t *testing.T, language, source string) int {
	t.Helper()
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/toolchain\n\ngo "+language+"\n")
	writeTestFile(t, filepath.Join(root, "main.go"), source)
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		// Another patch release than the verified one builds a working test.
		if diagnostic.Severity != "info" && diagnostic.Code != "go_toolchain_best_effort" {
			t.Errorf("scan was incomplete: %+v", diagnostic)
		}
	}
	calls := 0
	for _, edge := range result.Edges {
		if edge.Kind == "calls" {
			calls++
		}
	}
	return calls
}

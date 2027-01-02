package worker

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestScanWorkspaceFixture(t *testing.T) {
	root := fixtureRoot(t)
	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	if result.Coverage.ProjectCodeExecuted {
		t.Fatal("safe scan reported project code execution")
	}
	if result.Coverage.FilesDiscovered != 13 || result.Coverage.FilesAnalyzed != 13 || result.Coverage.FilesSkipped != 0 {
		t.Fatalf("unexpected file coverage: %+v", result.Coverage)
	}
	classified := result.Coverage.Resolved + result.Coverage.Candidates + result.Coverage.External + result.Coverage.Unresolved
	if classified != result.Coverage.DependencySites || classified != len(result.Sites) {
		t.Fatalf("site ledger mismatch: coverage=%+v sites=%d", result.Coverage, len(result.Sites))
	}
	if result.Coverage.Resolved == 0 || result.Coverage.Candidates == 0 || result.Coverage.External == 0 || result.Coverage.Unresolved == 0 {
		t.Fatalf("fixture should cover all resolution statuses: %+v", result.Coverage)
	}

	assertSiteStatus(t, result.Sites, "module_requirement", "example.com/shared", "resolved")
	assertSiteStatus(t, result.Sites, "module_requirement", "example.com/old", "resolved")
	assertSiteStatus(t, result.Sites, "module_requirement", "example.net/external", "external")
	assertSiteStatus(t, result.Sites, "import", "example.com/app/lib", "resolved")
	assertSiteStatus(t, result.Sites, "import", "example.net/vendored/pkg", "resolved")
	assertSiteStatus(t, result.Sites, "side_effect_import", "./legacy-relative-import", "unresolved")
	assertSiteStatus(t, result.Sites, "embed", "assets/*.txt", "candidates")
	assertSiteStatus(t, result.Sites, "cgo_import", "C", "external")
	assertSiteStatus(t, result.Sites, "cgo_library", "m", "external")
	assertSiteStatus(t, result.Sites, "cgo_header", "<stdlib.h>", "external")

	buildConditionFound := false
	for _, site := range result.Sites {
		if strings.HasSuffix(site.Evidence[0].Path, "app/lib/lib.go") && site.Condition.Op == "all" && len(site.Condition.Conditions) > 0 {
			buildConditionFound = true
		}
	}
	if !buildConditionFound {
		t.Fatal("dependencies from build-constrained file did not retain the condition AST")
	}

	generatedFound := false
	variants := map[string]bool{}
	nodesByID := map[string]Node{}
	sitesByID := map[string]Site{}
	for _, node := range result.Nodes {
		nodesByID[node.ID] = node
		if !strings.Contains(node.ID, ":sha256:") {
			t.Fatalf("node ID does not use canonical sha256 format: %s", node.ID)
		}
		if node.Kind == "package_instance" {
			modulePath, ok := node.Properties["module_path"].(string)
			if !ok {
				t.Fatalf("package %q has no string module_path", node.ID)
			}
			wantManifest, ok := map[string]string{
				"example.com/app":      "app/go.mod",
				"example.com/shared":   "shared/go.mod",
				"example.com/replaced": "replaced/go.mod",
			}[modulePath]
			if !ok {
				t.Fatalf("unexpected package module_path %q", modulePath)
			}
			if got, _ := node.Properties["manifest_path"].(string); got != wantManifest {
				t.Fatalf("package %q manifest_path = %q, want %q", modulePath, got, wantManifest)
			}
		}
		if node.Kind == "module" && strings.HasPrefix(node.Locator, "go-package:") {
			packagePath, ok := node.Properties["package_path"].(string)
			if !ok || packagePath != strings.TrimPrefix(node.Locator, "go-package:") {
				t.Fatalf("Go package %q package_path = %q, want locator path", node.ID, packagePath)
			}
		}
		if node.Kind == "file" && strings.HasSuffix(node.Locator, "app/lib/generated.go") {
			generatedFound, _ = node.Properties["generated"].(bool)
		}
		if node.Kind == "file" && node.Properties["language"] == "go" {
			relativePath := strings.TrimPrefix(node.Locator, "file:")
			wantManifest := ""
			switch {
			case strings.HasPrefix(relativePath, "app/"):
				wantManifest = "app/go.mod"
			case strings.HasPrefix(relativePath, "shared/"):
				wantManifest = "shared/go.mod"
			case strings.HasPrefix(relativePath, "replaced/"):
				wantManifest = "replaced/go.mod"
			}
			if wantManifest == "" {
				t.Fatalf("Go file %q is outside the fixture module roots", node.ID)
			}
			if got, _ := node.Properties["manifest_path"].(string); got != wantManifest {
				t.Fatalf("Go file %q manifest_path = %q, want %q", node.ID, got, wantManifest)
			}
		}
		if node.Kind == "build_unit" && strings.HasPrefix(node.Locator, "go-unit:example.com/app/lib#") {
			variants[node.Properties["variant"].(string)] = true
		}
	}
	for _, site := range result.Sites {
		sitesByID[site.ID] = site
		if !strings.Contains(site.ID, ":sha256:") {
			t.Fatalf("site ID does not use canonical sha256 format: %s", site.ID)
		}
		if site.ResolutionStatus == "external" {
			if target := nodesByID[site.TargetIDs[0]]; target.Kind != "external_system" {
				t.Fatalf("external site targets %q instead of external_system: %+v", target.Kind, site)
			}
		}
		wantNativeLocator := ""
		switch site.Kind {
		case "cgo_import":
			wantNativeLocator = "native-toolchain:c"
		case "cgo_library":
			wantNativeLocator = "native-library:m"
		case "cgo_header":
			wantNativeLocator = "native-header:<stdlib.h>"
		}
		if wantNativeLocator != "" {
			target := nodesByID[site.TargetIDs[0]]
			if target.Locator != wantNativeLocator || target.Properties["native_kind"] == "" ||
				site.Evidence[0].Properties["callgraph_boundary"] == "" {
				t.Fatalf("native boundary identity was not normalized: want=%q site=%+v target=%+v", wantNativeLocator, site, target)
			}
		}
		for _, evidence := range site.Evidence {
			extractor := "go-static-worker"
			if evidence.Kind == "semantic" {
				extractor = "go-types"
			}
			if evidence.Extractor != extractor || evidence.ExtractorVersion != AdapterVersion {
				t.Fatalf("site evidence lacks extractor identity: %+v", evidence)
			}
		}
	}
	if got := result.Profile.Properties["go_callgraph_boundary_site_count"]; got != "3" {
		t.Fatalf("workspace native boundary count = %q, want 3: %+v", got, result.Profile.Properties)
	}
	boundaryDiagnostics := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "go_callgraph_limit" {
			continue
		}
		boundaryDiagnostics++
		siteID, _ := diagnostic.Properties["site_id"].(string)
		if _, ok := sitesByID[siteID]; !ok {
			t.Fatalf("native boundary diagnostic has no site: %+v", diagnostic)
		}
	}
	if boundaryDiagnostics != 3 {
		t.Fatalf("workspace native boundary diagnostics = %d, want 3: %+v", boundaryDiagnostics, result.Diagnostics)
	}
	for _, edge := range result.Edges {
		if edge.Environment != "any" {
			t.Fatalf("edge lacks environment: %+v", edge)
		}
		if edge.Evidence == nil {
			t.Fatalf("edge evidence must be an array: %+v", edge)
		}
		extractor := ""
		switch edge.Phase {
		case "source":
			extractor = "go-static-worker"
		case "semantic":
			extractor = "go-types"
		default:
			t.Fatalf("edge has invalid phase: %+v", edge)
		}
		for _, evidence := range edge.Evidence {
			if evidence.Extractor != extractor || evidence.ExtractorVersion != AdapterVersion {
				t.Fatalf("edge evidence lacks extractor identity: %+v", evidence)
			}
		}
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.ID == "" || !strings.Contains(diagnostic.ID, ":sha256:") {
			t.Fatalf("diagnostic has no stable ID: %+v", diagnostic)
		}
	}
	if !generatedFound {
		t.Fatal("standard generated marker was not detected")
	}
	for _, variant := range []string{"normal", "internal_test", "external_test"} {
		if !variants[variant] {
			t.Fatalf("missing package variant %q; got %v", variant, variants)
		}
	}

	if _, err := os.Stat(filepath.Join(root, "app", "lib", "generator-was-run")); !os.IsNotExist(err) {
		t.Fatalf("go:generate command appears to have run: %v", err)
	}
	foundGenerateDiagnostic := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "go_generate_not_executed" {
			foundGenerateDiagnostic = true
		}
	}
	if !foundGenerateDiagnostic {
		t.Fatal("go:generate non-execution was not recorded")
	}
}

func TestInventoryRejectsUnsafeOrOverlappingExclusions(t *testing.T) {
	for _, excluded := range []string{"../escape.go", "/absolute.go", "app/file.go", "app/.git/config", ".hg/store", "app/.svn/entries"} {
		t.Run(excluded, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "inventory.json")
			data, err := json.Marshal(repositoryInventoryDocument{
				ContractVersion: repositoryInventoryContractVersion,
				Paths:           []string{"app/file.go"},
				ExcludedPaths:   []string{excluded},
			})
			if err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, file, string(data))
			if _, err := readRepositoryInventory(file); err == nil {
				t.Fatalf("invalid excluded path accepted: %q", excluded)
			}
		})
	}
}

// Rust の一覧は .bzr を走査するため、除外に一致したファイルが届く。受理しても
// go:embed からは参照できない。
func TestInventoryAcceptsExcludedBazaarFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/visible\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nimport \"embed\"\n//go:embed data/*.txt\nvar Data embed.FS\n")
	writeTestFile(t, filepath.Join(root, "metadata.go"), "package app\n//go:embed .bzr/format\nvar Format string\n")
	writeTestFile(t, filepath.Join(root, "data", "keep.txt"), "keep")
	for _, name := range []string{".bzr/README", ".bzr/format", "app/.bzr/README"} {
		writeTestFile(t, filepath.Join(root, filepath.FromSlash(name)), "metadata")
	}
	file := filepath.Join(t.TempDir(), "inventory.json")
	writeTestFile(t, file, `{"contract_version":"depgraph-repository-file-inventory-v1","paths":[".bzr/format","data/keep.txt","go.mod","main.go","metadata.go"],"excluded_paths":[".bzr/README","app/.bzr/README"]}`)
	inventory, err := readRepositoryInventory(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".bzr/README", "app/.bzr/README"} {
		if !inventory.excluded(name) || inventory.contains(name) {
			t.Fatalf("exclusion was not applied: %q", name)
		}
	}
	result, err := scan(root, inventory, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSiteStatus(t, result.Sites, "embed", "data/*.txt", "resolved")
	assertSiteStatus(t, result.Sites, "embed", ".bzr/format", "unresolved")
}

func TestInventoryWithoutExplicitExcludesLoadsGeneratedGoSources(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/generated\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, ".gitignore"), "*.pb.go\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nfunc Run() { Generated() }\n")
	writeTestFile(t, filepath.Join(root, "api.pb.go"), "package app\nfunc Generated() {}\n")
	result, err := scan(root, &repositoryInventory{paths: []string{"go.mod", "main.go"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	properties := result.Profile.Properties
	if properties["go_packages_status"] != "loaded" || properties["go_packages_typed_files"] != "2" {
		t.Fatalf("generated code missing from typed load: %+v diagnostics=%+v", properties, result.Diagnostics)
	}
}

func TestExplicitExcludesPreserveGeneratedGoSources(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/visible\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "app", "main.go"), "package app\nimport _ \"embed\"\n//go:embed data/*.txt\nvar data string\nfunc Kept() { Generated() }\n")
	writeTestFile(t, filepath.Join(root, "app", "api.pb.go"), "package app\nfunc Generated() {}\n")
	writeTestFile(t, filepath.Join(root, "app", "hide.go"), "package app\nfunc Hidden() {}\nfunc Generated() {}\n")
	writeTestFile(t, filepath.Join(root, "app", "data", "keep.txt"), "keep")
	writeTestFile(t, filepath.Join(root, "app", "data", "hide.txt"), "hidden")
	paths := []string{"app/main.go"}
	file := filepath.Join(t.TempDir(), "inventory.json")
	writeTestFile(t, file, `{"contract_version":"depgraph-repository-file-inventory-v1","paths":["app/main.go","app/data/keep.txt","go.mod"],"excluded_paths":["app/hide.go","app/data/hide.txt"]}`)
	inventory, err := readRepositoryInventory(file)
	if err != nil {
		t.Fatal(err)
	}
	request := AnalysisUnitRequest{
		ContractVersion: AnalysisUnitContractVersion, UnitID: "analysis-unit:visible",
		Adapter: AdapterName, UnitRoot: ".", SourcePaths: paths, ContextPaths: paths,
		Stage: AnalysisUnitStageTyped, ChunkID: "chunk-visible", ChunkCount: 1,
		ContextFingerprint: "context-sha256:visible",
		Split:              splitTestPackageBinding("package", "whole", paths, []string{"app"}, nil),
	}
	for _, mode := range []string{"module", "package"} {
		t.Run(mode, func(t *testing.T) {
			var unit *AnalysisUnitRequest
			var options scanOptions
			if mode == "package" {
				unit = &request
				options = request.scanOptions("")
			}
			result, err := scanWithOptions(root, inventory, unit, nil, options)
			if err != nil {
				t.Fatal(err)
			}
			properties := result.Profile.Properties
			if properties["go_packages_status"] != "loaded" || properties["go_packages_active_files"] != "2" || properties["go_packages_typed_files"] != "2" || properties["go_packages_embed_files"] != "1" {
				t.Fatalf("unexpected Go loader inputs: %+v diagnostics=%+v", properties, result.Diagnostics)
			}
			data, err := json.Marshal(result)
			if err != nil || bytes.Contains(data, []byte("Hidden")) || bytes.Contains(data, []byte("hide.go")) || bytes.Contains(data, []byte("hide.txt")) {
				t.Fatalf("excluded source entered the graph: %v %s", err, data)
			}
		})
	}
}

func TestScanWithInventoryExcludesIgnoredNestedWorkspace(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".branches", "feature"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod":                         "module example.test/inventory\n\ngo 1.26\n",
		"main.go":                        "package inventory\n\nfunc Kept() {}\n",
		".branches/feature/go.mod":       "module example.test/ignored\n\ngo 1.26\n",
		".branches/feature/generated.go": "package ignored\n\nfunc Ignored() {}\n",
		".branches/feature/generated.s":  "TEXT ·Ignored(SB),$0-0\nRET\n",
	}
	for relative, contents := range files {
		absolute := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(absolute), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(absolute, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inventoryFile := filepath.Join(t.TempDir(), "inventory.json")
	inventory, err := json.Marshal(repositoryInventoryDocument{
		ContractVersion: repositoryInventoryContractVersion,
		Paths:           []string{"go.mod", "main.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inventoryFile, inventory, 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := ScanWithInventory(root, inventoryFile)
	if err != nil {
		t.Fatalf("ScanWithInventory() error = %v", err)
	}
	serialized, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serialized, []byte(".branches")) || bytes.Contains(serialized, []byte("example.test/ignored")) {
		t.Fatalf("ignored nested workspace entered the graph: %s", serialized)
	}
	if result.Coverage.FilesAnalyzed == 0 {
		t.Fatalf("tracked source was not analyzed: %+v", result.Coverage)
	}
}

func TestSiblingModulesRequireGoWorkOrLocalReplaceForResolution(t *testing.T) {
	tests := []struct {
		name      string
		goWork    string
		replace   string
		wantState string
	}{
		{name: "unrelated sibling", wantState: "external"},
		{
			name:      "go work members",
			goWork:    "go 1.26.1\n\nuse (\n\t./app\n\t./lib\n)\n",
			wantState: "resolved",
		},
		{
			name:      "module local replace",
			replace:   "\nreplace example.com/lib => ../lib\n",
			wantState: "resolved",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "app", "go.mod"), "module example.com/app\n\ngo 1.26.1\n\nrequire example.com/lib v1.0.0\n"+test.replace)
			writeTestFile(t, filepath.Join(root, "app", "main.go"), "package app\n\nimport _ \"example.com/lib/pkg\"\n")
			writeTestFile(t, filepath.Join(root, "lib", "go.mod"), "module example.com/lib\n\ngo 1.26.1\n")
			writeTestFile(t, filepath.Join(root, "lib", "pkg", "lib.go"), "package pkg\n")
			if test.goWork != "" {
				writeTestFile(t, filepath.Join(root, "go.work"), test.goWork)
			}

			result, err := Scan(root)
			if err != nil {
				t.Fatalf("Scan() error = %v", err)
			}
			assertSiteStatus(t, result.Sites, "module_requirement", "example.com/lib", test.wantState)
			assertSiteStatus(t, result.Sites, "side_effect_import", "example.com/lib/pkg", test.wantState)
		})
	}
}

func TestImportsOfMissingLocalPackagesAreUnresolved(t *testing.T) {
	for _, test := range []struct {
		name       string
		files      map[string]string
		excluded   []string
		importPath string
		want       string
	}{
		{name: "own module without a dot", importPath: "myapp/gen/missing", want: "unresolved"},
		{name: "directory without Go files", files: map[string]string{"gen/schema.sql": ""}, importPath: "myapp/gen", want: "unresolved"},
		{name: "file in place of a directory", files: map[string]string{"gen": ""}, importPath: "myapp/gen/api", want: "unresolved"},
		{name: "excluded Go files", files: map[string]string{"gen/a.go": "package gen\n"}, excluded: []string{"gen/a.go"}, importPath: "myapp/gen", want: "external"},
		{name: "package that is not scanned", files: map[string]string{"testdata/a/a.go": "package a\n"}, importPath: "myapp/testdata/a", want: "external"},
		{name: "standard package below the module path", files: map[string]string{"go.mod": "module net\n\ngo 1.26\n"}, importPath: "net/http", want: "external"},
		{name: "directory that the cache does not watch", importPath: "myapp/target/gen", want: "external"},
		{name: "path that is not canonical", importPath: "myapp/gen/../missing", want: "external"},
		{name: "absolute path", importPath: "/myapp/gen", want: "external"},
		{name: "similar module path", importPath: "myapplication/gen", want: "external"},
		{
			name: "required nested module", importPath: "myapp/nested/pkg", want: "external",
			files: map[string]string{"go.mod": "module myapp\n\ngo 1.26\n\nrequire myapp/nested v1.0.0\n"},
		},
		{
			name: "nested module that is not local", importPath: "myapp/nested/pkg", want: "external",
			files: map[string]string{"nested/go.mod": "module myapp/nested\n\ngo 1.26\n"},
		},
		{
			name: "workspace member", importPath: "example.test/lib/missing", want: "unresolved",
			files: map[string]string{"go.work": "go 1.26\n\nuse (\n\t.\n\t./lib\n)\n", "lib/go.mod": "module example.test/lib\n\ngo 1.26\n"},
		},
		{
			name: "workspace that also requires a remote version", importPath: "example.test/lib/missing", want: "external",
			files: map[string]string{
				"go.mod":     "module myapp\n\ngo 1.26\n\nrequire example.test/lib v1.1.0\n",
				"go.work":    "go 1.26\n\nuse (\n\t.\n\t./b\n)\n\nreplace example.test/lib v1.0.0 => ./lib\n",
				"b/go.mod":   "module example.test/b\n\ngo 1.26\n\nrequire example.test/lib v1.0.0\n",
				"lib/go.mod": "module example.test/lib\n\ngo 1.26\n",
			},
		},
		{
			name: "go.mod that is only partly read", importPath: "myapp/nested/pkg", want: "external",
			files: map[string]string{"go.mod": "module myapp\n\ngo 1.26\n\nrequire myapp/nested\n"},
		},
		{
			name: "member whose go.mod is only partly read", importPath: "myapp/nested/pkg", want: "external",
			files: map[string]string{"go.work": "go 1.26\n\nuse (\n\t.\n\t./b\n)\n", "b/go.mod": "module example.test/b\n\ngo 1.26\n\nrequire myapp/nested\n"},
		},
		{
			name: "workspace with a member outside the root", importPath: "myapp/lib", want: "external",
			files: map[string]string{"go.work": "go 1.26\n\nuse (\n\t.\n\t../lib\n)\n"},
		},
		{
			name: "workspace that is only partly read", importPath: "myapp/lib", want: "external",
			files: map[string]string{"go.work": "go 1.26\n\nuse .\nunknown ./lib\n"},
		},
		{
			name: "submodule that is not checked out", importPath: "myapp/submodule/pkg", want: "external",
			files: map[string]string{".gitmodules": "[submodule \"submodule\"]\n\tpath = submodule\n\turl = https://example.test/submodule\n"},
		},
		{
			name: "local replacement", importPath: "example.test/lib/missing", want: "unresolved",
			files: map[string]string{
				"go.mod":     "module myapp\n\ngo 1.26\n\nrequire example.test/lib v1.0.0\n\nreplace example.test/lib => ./lib\n",
				"lib/go.mod": "module example.test/renamed\n\ngo 1.26\n",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n")
			writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nimport _ "+strconv.Quote(test.importPath)+"\n\nfunc main() {}\n")
			for path, content := range test.files {
				writeTestFile(t, filepath.Join(root, path), content)
			}
			var inventory *repositoryInventory
			if test.excluded != nil {
				inventory = &repositoryInventory{paths: []string{"go.mod", "main.go"}, excludedPaths: test.excluded}
			}
			result, err := scan(root, inventory, nil)
			if err != nil {
				t.Fatal(err)
			}
			assertSiteStatus(t, result.Sites, "side_effect_import", test.importPath, test.want)
		})
	}
}

func TestLinkedDirectoryOutsideTheRootIsNotAMissingPackage(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nimport _ \"myapp/linked\"\n\nfunc main() {}\n")
	if err := os.Symlink(t.TempDir(), filepath.Join(root, "linked")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	assertSiteStatus(t, result.Sites, "side_effect_import", "myapp/linked", "external")
}

func TestGoModDirectivesKeepTheScanComplete(t *testing.T) {
	for _, directive := range []string{
		"tool myapp/cmd/gen", "tool (\n\tmyapp/cmd/gen\n)", "ignore ./node_modules", "ignore (\n\tstatic\n)", "godebug default=go1.21",
		"exclude example.test/x v1.0.0", "retract v1.0.0", "retract (\n\t[v1.0.0, v1.1.0] // broken\n)",
	} {
		t.Run(directive, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n\n"+directive+"\n")
			writeTestFile(t, filepath.Join(root, "cmd", "gen", "main.go"), "package main\n\nfunc main() {}\n")
			result, err := Scan(root)
			if err != nil {
				t.Fatal(err)
			}
			if got := result.Coverage.Completeness; !slices.Contains(got, "syntax-complete") || !slices.Contains(got, "semantic-complete") {
				t.Fatalf("completeness = %v, diagnostics = %+v", got, result.Diagnostics)
			}
		})
	}
}

func TestGoModToolsAreModuleDependencies(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n\nignore ./web\n\ntool ()\n\ntool (\n\texample.test/tools/stringer\n\tmyapp/cmd/gen\n\tmyapp/cmd/missing\n)\n\nrequire example.test/tools v1.0.0 // indirect\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nimport \"example.test/tools/stringer\"\n\nfunc main() { stringer.Run() }\n")
	writeTestFile(t, filepath.Join(root, "cmd", "gen", "main.go"), "package main\n\nfunc main() {}\n")
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result.Diagnostics, "identity_conflict") {
		t.Fatalf("unexpected conflict: %+v", result.Diagnostics)
	}
	nodes := map[string]Node{}
	for _, node := range result.Nodes {
		nodes[node.ID] = node
	}
	for specifier, want := range map[string]struct{ status, locator string }{
		"example.test/tools/stringer": {"external", "go-import:example.test/tools/stringer"},
		"myapp/cmd/gen":               {"resolved", "go-package:myapp/cmd/gen"},
		"myapp/cmd/missing":           {"unresolved", "unknown:go-import:myapp/cmd/missing"},
	} {
		site := findSite(result.Sites, "side_effect_import", specifier)
		if site == nil || site.ResolutionStatus != want.status || len(site.TargetIDs) != 1 || nodes[site.TargetIDs[0]].Locator != want.locator {
			t.Fatalf("site of %s = %+v, want %+v", specifier, site, want)
		}
		if got := nodes[site.Source].Properties["ignored_directories"]; !reflect.DeepEqual(got, []string{"./web"}) {
			t.Fatalf("source of %s ignores %v", specifier, got)
		}
		if !slices.ContainsFunc(result.Edges, func(edge Edge) bool { return edge.SiteID == site.ID && edge.Kind == "side_effect_imports" }) {
			t.Fatalf("%s has no edge", specifier)
		}
	}
	for _, file := range result.Files {
		if file.Path == "go.mod" && (file.DiscoveredSites != 4 || file.EmittedSites != 4 || file.Skipped) {
			t.Fatalf("unexpected go.mod completion: %+v", file)
		}
	}
}

func TestGoWorkWithoutDependencyDirectivesKeepsTypedLoading(t *testing.T) {
	for name, header := range map[string]string{
		"godebug": "go 1.26\n\ngodebug default=go1.21\n", "godebug block": "go 1.26\n\ngodebug (\n\tdefault=go1.21\n)\n", "no go directive": "",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "go.work"), header+"\nuse (\n\t./a\n\t./b\n)\n")
			writeTestFile(t, filepath.Join(root, "a", "go.mod"), "module example.test/a\n\ngo 1.18\n")
			writeTestFile(t, filepath.Join(root, "a", "a.go"), "package a\n\nfunc F() int { return 1 }\n")
			writeTestFile(t, filepath.Join(root, "b", "go.mod"), "module example.test/b\n\ngo 1.18\n")
			writeTestFile(t, filepath.Join(root, "b", "main.go"), "package main\n\nimport \"example.test/a\"\n\nfunc main() { println(a.F()) }\n")
			result, err := Scan(root)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(result.Coverage.Completeness, "semantic-complete") {
				t.Fatalf("completeness = %v, diagnostics = %+v", result.Coverage.Completeness, result.Diagnostics)
			}
			assertSiteStatus(t, result.Sites, "call", "example.test/a.F", "resolved")
		})
	}
}

func TestMissingLocalPackageKeepsItsImportPath(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nimport _ \"myapp/gen\"\n\nfunc main() {}\n")
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	site := findSite(result.Sites, "side_effect_import", "myapp/gen")
	if site == nil || len(site.TargetIDs) != 1 || site.Reason == "" {
		t.Fatalf("unexpected site %+v", site)
	}
	index := slices.IndexFunc(result.Nodes, func(node Node) bool { return node.ID == site.TargetIDs[0] })
	if index < 0 || result.Nodes[index].Kind != "unknown_target" || result.Nodes[index].Properties["import_path"] != "myapp/gen" {
		t.Fatalf("unexpected target of %+v", site)
	}
}

func TestStandardLibraryPropertyUsesTheStandardPackages(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nimport (\n\t_ \"net/http\"\n\t_ \"syscall/js\"\n\t_ \"unknown/pkg\"\n)\n\nfunc main() {}\n")
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, node := range result.Nodes {
		if path, ok := strings.CutPrefix(node.Locator, "go-import:"); ok {
			got[path] = node.Properties["standard_library"]
		}
	}
	want := map[string]any{"net/http": true, "syscall/js": true, "unknown/pkg": false}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("standard_library = %v, want %v", got, want)
	}
}

func TestImportableStandardPackagesMatchToolchain(t *testing.T) {
	if runtime.Version() != "go"+verifiedGoVersion {
		t.Skipf("the list is the one of go%s", verifiedGoVersion)
	}
	output, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(strings.TrimSpace(string(output)), "src")
	got := map[string]bool{}
	err = filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			name := entry.Name()
			if path == filepath.Join(source, "cmd") || name == "internal" || name == "vendor" || shouldSkipDirectory(name) {
				return fs.SkipDir
			}
			return nil
		}
		directory := filepath.Dir(path)
		if directory != source && isGoSourceFileName(entry.Name()) && !strings.HasSuffix(entry.Name(), "_test.go") {
			got[relativePath(source, directory)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, importableStandardPackages) {
		t.Fatalf("standard packages = %v, want %v", sortedStrings(importableStandardPackages), sortedStrings(got))
	}
}

func TestImportEvidenceRecordsExplicitImportNames(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/app\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "util", "util.go"), "package util\n")
	writeTestFile(t, filepath.Join(root, "main.go"), `package app

import (
	utilpkg "example.com/app/util"
	. "example.net/dot/pkg"
	_ "example.net/blank/pkg"
	"strings"
	legacy "./legacy"
)
`)

	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	tests := []struct {
		kind, specifier string
		want            map[string]any
	}{
		{kind: "import", specifier: "example.com/app/util", want: map[string]any{"local_name": "utilpkg"}},
		{kind: "import", specifier: "example.net/dot/pkg", want: map[string]any{"glob": true}},
		{kind: "side_effect_import", specifier: "example.net/blank/pkg", want: map[string]any{}},
		{kind: "import", specifier: "strings", want: map[string]any{}},
		{kind: "import", specifier: "./legacy", want: map[string]any{"local_name": "legacy"}},
	}
	for _, test := range tests {
		site := findSite(result.Sites, test.kind, test.specifier)
		if site == nil || len(site.Evidence) != 1 {
			t.Fatalf("%s %s site is missing: %+v", test.kind, test.specifier, site)
		}
		if !reflect.DeepEqual(site.Evidence[0].Properties, test.want) {
			t.Fatalf("%s site evidence properties = %#v, want %#v", test.specifier, site.Evidence[0].Properties, test.want)
		}
		for _, edge := range result.Edges {
			if edge.SiteID == site.ID && !reflect.DeepEqual(edge.Evidence[0].Properties, test.want) {
				t.Fatalf("%s edge evidence properties = %#v, want %#v", test.specifier, edge.Evidence[0].Properties, test.want)
			}
		}
	}
}

func TestRemoteReplacementUsesResolvedPackageLocator(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), `module example.com/app

go 1.26.1

require example.com/original v1.0.0
replace example.com/original v1.0.0 => example.net/fork v2.3.4
`)
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\n")

	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	site := findSite(result.Sites, "module_requirement", "example.com/original")
	if site == nil || site.ResolutionStatus != "external" || len(site.TargetIDs) != 1 {
		t.Fatalf("remote replacement site was not external: %+v", site)
	}
	var target *Node
	for index := range result.Nodes {
		if result.Nodes[index].ID == site.TargetIDs[0] {
			target = &result.Nodes[index]
			break
		}
	}
	if target == nil {
		t.Fatalf("replacement target %q was not emitted", site.TargetIDs[0])
	}
	if target.Locator != "gomod:example.net/fork@v2.3.4" || target.DisplayName != "example.net/fork" {
		t.Fatalf("replacement target retained the requested locator: %+v", target)
	}
	for key, expected := range map[string]string{
		"module_path":           "example.net/fork",
		"version":               "v2.3.4",
		"requested_module_path": "example.com/original",
		"requested_version":     "v1.0.0",
		"replace_path":          "example.net/fork",
		"replace_version":       "v2.3.4",
	} {
		if target.Properties[key] != expected {
			t.Fatalf("replacement target property %s=%v, want %q: %+v", key, target.Properties[key], expected, target)
		}
	}
}

func TestProfileConfigurationIsReflectedWithoutExecutingTools(t *testing.T) {
	t.Setenv("DEPGRAPH_PROFILE_CONFIG", `{"go_tags":[" linux ","integration","integration",""]}`)
	result, err := Scan(fixtureRoot(t))
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if !reflect.DeepEqual(result.Profile.Features, []string{"integration", "linux"}) {
		t.Fatalf("configured tags were not canonicalized: %v", result.Profile.Features)
	}
	if result.Profile.Environment["GO_TAGS"] != "integration,linux" {
		t.Fatalf("configured tags were not recorded in the environment: %+v", result.Profile.Environment)
	}
	if result.Profile.ID == "go:host:normal-tests" {
		t.Fatal("non-default profile should have a distinct stable ID")
	}
	t.Setenv("DEPGRAPH_PROFILE_CONFIG", `{"go_tags":["integration","linux"]}`)
	reordered, err := Scan(fixtureRoot(t))
	if err != nil {
		t.Fatalf("Scan() with reordered tags error = %v", err)
	}
	if reordered.Profile.ID != result.Profile.ID || !reflect.DeepEqual(reordered.Profile.Features, result.Profile.Features) {
		t.Fatalf("equivalent tag sets changed profile identity: first=%+v second=%+v", result.Profile, reordered.Profile)
	}
}

func TestProfileIdentityIncludesHostAndEffectiveCgoAxes(t *testing.T) {
	linux := goProfileID("linux", "amd64", "0", nil, "rta-cha", "complete", "snapshot-a")
	darwin := goProfileID("darwin", "amd64", "0", nil, "rta-cha", "complete", "snapshot-a")
	linuxCgo := goProfileID("linux", "amd64", "1", nil, "rta-cha", "complete", "snapshot-a")
	if linux == darwin || linux == linuxCgo || darwin == linuxCgo {
		t.Fatalf("distinct effective Go profiles collided: linux=%s darwin=%s cgo=%s", linux, darwin, linuxCgo)
	}
	first := goProfileID("linux", "amd64", "0", []string{" integration ", "linux", "integration"}, "rta-cha", "complete", "snapshot-a")
	second := goProfileID("linux", "amd64", "0", []string{"linux", "integration"}, "rta-cha", "complete", "snapshot-a")
	if first != second {
		t.Fatalf("equivalent Go tag sets changed profile identity: first=%s second=%s", first, second)
	}

	result, err := Scan(fixtureRoot(t))
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if result.Profile.ID != goProfileID(runtime.GOOS, runtime.GOARCH, "0", nil, "rta-cha", result.Profile.Properties["go_dependency_snapshot_status"], result.Profile.Properties["go_dependency_snapshot_fingerprint"]) {
		t.Fatalf("default profile omitted an effective host axis: %+v", result.Profile)
	}
	if result.Profile.Environment["CGO_ENABLED"] != "0" {
		t.Fatalf("profile did not report constrained cgo state: %+v", result.Profile.Environment)
	}
}

func TestVTAProfileIsExplicitAndIdentityScoped(t *testing.T) {
	root := fixtureRoot(t)
	defaultResult, err := Scan(root)
	if err != nil {
		t.Fatalf("default Scan() error = %v", err)
	}
	if defaultResult.Profile.Properties["go_call_graph_requested"] != "rta-cha" {
		t.Fatalf("default call graph mode = %q, want rta-cha", defaultResult.Profile.Properties["go_call_graph_requested"])
	}

	t.Setenv("DEPGRAPH_PROFILE_CONFIG", `{"go_call_graph":"vta"}`)
	vtaResult, err := Scan(root)
	if err != nil {
		t.Fatalf("VTA Scan() error = %v", err)
	}
	if vtaResult.Profile.Properties["go_call_graph_requested"] != "vta" ||
		vtaResult.Profile.ID != goProfileID(runtime.GOOS, runtime.GOARCH, "0", nil, "vta", vtaResult.Profile.Properties["go_dependency_snapshot_status"], vtaResult.Profile.Properties["go_dependency_snapshot_fingerprint"]) ||
		vtaResult.Profile.ID == defaultResult.Profile.ID {
		t.Fatalf("VTA profile was not explicitly identity-scoped: default=%+v vta=%+v", defaultResult.Profile, vtaResult.Profile)
	}

	// Direct worker invocation is fail-closed even if it bypasses core config
	// validation: an unknown analysis mode cannot silently enable VTA.
	t.Setenv("DEPGRAPH_PROFILE_CONFIG", `{"go_call_graph":"pta"}`)
	invalidResult, err := Scan(root)
	if err != nil {
		t.Fatalf("invalid direct worker profile Scan() error = %v", err)
	}
	if invalidResult.Profile.Properties["go_call_graph_requested"] != "rta-cha" || invalidResult.Profile.ID != defaultResult.Profile.ID {
		t.Fatalf("unknown direct worker mode did not fall back to the default profile: %+v", invalidResult.Profile)
	}
}

func TestLineCommentCgoPreamblePreservesDirectiveConditions(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/cgo-safe\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "cgo.go"), `package cgosafe

// #cgo linux,!windows LDFLAGS: -lm -lssl
// #include <stdlib.h>
import "C"
`)

	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	for _, library := range []string{"m", "ssl"} {
		site := findSite(result.Sites, "cgo_library", library)
		if site == nil {
			t.Fatalf("missing line-comment cgo library site %q: %+v", library, result.Sites)
		}
		for _, key := range []string{"go.build_tag:cgo", "go.build_tag:linux"} {
			if !conditionDefines(site.Condition, key) {
				t.Fatalf("cgo library %q lost condition %q: %+v", library, key, site.Condition)
			}
		}
		if !conditionNegates(site.Condition, "go.build_tag:windows") {
			t.Fatalf("cgo library %q lost !windows condition: %+v", library, site.Condition)
		}
	}
	if findSite(result.Sites, "cgo_header", "<stdlib.h>") == nil {
		t.Fatalf("missing line-comment cgo header site: %+v", result.Sites)
	}
}

func TestCgoConstraintOptionsUseOrOfCommaConjunctions(t *testing.T) {
	directive, arguments, condition, ok := parseCgoDirective("#cgo linux,amd64 darwin,!cgo LDFLAGS: -lm")
	if !ok || directive != "LDFLAGS" || arguments != "-lm" {
		t.Fatalf("parseCgoDirective() = %q %q %+v %v", directive, arguments, condition, ok)
	}
	if condition.Op != "any" || len(condition.Conditions) != 2 {
		t.Fatalf("space-separated cgo options must be OR branches: %+v", condition)
	}
	if !conditionDefines(condition, "go.build_tag:linux") || !conditionDefines(condition, "go.build_tag:amd64") || !conditionDefines(condition, "go.build_tag:darwin") {
		t.Fatalf("cgo option terms were lost: %+v", condition)
	}
	if !conditionNegates(condition, "go.build_tag:cgo") {
		t.Fatalf("negated cgo option term was lost: %+v", condition)
	}
	for _, branch := range condition.Conditions {
		if branch.Op != "all" || len(branch.Conditions) != 2 {
			t.Fatalf("each comma-separated option must remain an AND branch: %+v", condition)
		}
	}
}

func TestBrokenSourceRecordsRecoverableSkippedSiteLedger(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/broken\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "broken.go"), "package broken\n\nimport (\n\t\"fmt\"\n\t\"example.invalid/missing\"\n")

	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	var completion *FileCompletion
	for index := range result.Files {
		if result.Files[index].Path == "broken.go" {
			completion = &result.Files[index]
			break
		}
	}
	if completion == nil {
		t.Fatalf("broken source has no file completion: %+v", result.Files)
	}
	if !completion.Skipped || completion.SkippedSites != 1 || completion.Reason == "" {
		t.Fatalf("broken source lacks skipped-site reason: %+v", completion)
	}
	if completion.DiscoveredSites != completion.EmittedSites+completion.SkippedSites {
		t.Fatalf("broken source ledger is not conserved: %+v", completion)
	}
	if result.Coverage.UnsupportedSyntax == 0 || result.Coverage.FilesSkipped == 0 || result.Coverage.ProjectCodeExecuted {
		t.Fatalf("broken source coverage is not recoverable/incomplete: %+v", result.Coverage)
	}

	var output bytes.Buffer
	if err := Emit(&output, "broken-ledger", result); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}
	protocolHasSkippedSites := false
	for scanner := bufio.NewScanner(&output); scanner.Scan(); {
		var event map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatalf("decode protocol event: %v", err)
		}
		if event["event"] == "file_completed" && event["path"] == "broken.go" {
			protocolHasSkippedSites = event["skipped_sites"] == float64(1) && event["reason"] != ""
		}
	}
	if !protocolHasSkippedSites {
		t.Fatalf("file_completed omitted skipped_sites/reason: %s", output.String())
	}
}

func TestMalformedManifestsRetainValidSitesAndConserveCoverage(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), `module example.com/malformed
go 1.26.1
require (
	example.com/kept v1.0.0
	example.com/missing-version
)
future example.com/unmodeled v2.0.0
`)
	writeTestFile(t, filepath.Join(root, "go.work"), `go 1.26.1
use .
future default=go1.26.1
replace example.com/broken =>
`)
	writeTestFile(t, filepath.Join(root, "main.go"), "package malformed\n")

	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	assertSiteStatus(t, result.Sites, "module_requirement", "example.com/kept", "external")
	if result.Coverage.UnsupportedSyntax != 4 || result.Coverage.FilesSkipped != 2 {
		t.Fatalf("malformed manifests did not make strict coverage incomplete: %+v", result.Coverage)
	}
	if !containsString(result.Coverage.Reasons, "unsupported-syntax") || !containsString(result.Coverage.Reasons, "files-skipped") {
		t.Fatalf("manifest incompleteness reasons are missing: %+v", result.Coverage.Reasons)
	}

	completions := map[string]FileCompletion{}
	for _, completion := range result.Files {
		if completion.DiscoveredSites != completion.EmittedSites+completion.SkippedSites {
			t.Fatalf("file ledger is not conserved: %+v", completion)
		}
		completions[completion.Path] = completion
	}
	if completion := completions["go.mod"]; completion.EmittedSites != 1 || completion.SkippedSites != 2 || !completion.Skipped || completion.Reason == "" {
		t.Fatalf("go.mod malformed directive ledger is incomplete: %+v", completion)
	}
	if completion := completions["go.work"]; completion.EmittedSites != 0 || completion.SkippedSites != 2 || !completion.Skipped || completion.Reason == "" {
		t.Fatalf("go.work malformed directive ledger is incomplete: %+v", completion)
	}
}

func TestManifestReadFailureUsesOneSkippedLedgerEntry(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/read-failure\ngo 1.26.1\nrequire example.com/kept v1.0.0\n"+strings.Repeat("x", 70*1024)+"\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package readfailure\n")

	result, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	assertSiteStatus(t, result.Sites, "module_requirement", "example.com/kept", "external")
	for _, completion := range result.Files {
		if completion.Path != "go.mod" {
			continue
		}
		if completion.EmittedSites != 1 || completion.SkippedSites != 1 || completion.DiscoveredSites != 2 || !completion.Skipped {
			t.Fatalf("manifest read failure was dropped or double-counted: %+v", completion)
		}
		if result.Coverage.UnsupportedSyntax != 0 {
			t.Fatalf("read failure was also counted as unsupported syntax: %+v", result.Coverage)
		}
		return
	}
	t.Fatalf("go.mod completion missing: %+v", result.Files)
}

func TestProfileScopedGraphIDsChangeWithEffectiveProfile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/profiled\ngo 1.26.1\nrequire example.net/external v1.0.0\nexclude example.net/unmodeled v0.9.0\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package profiled\nimport (\n _ \"fmt\"\n _ \"./relative\"\n)\n")

	t.Setenv("DEPGRAPH_PROFILE_CONFIG", `{"go_tags":["alpha"]}`)
	alpha, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan(alpha) error = %v", err)
	}
	alphaAgain, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan(alpha again) error = %v", err)
	}
	if !reflect.DeepEqual(alpha.Nodes, alphaAgain.Nodes) || !reflect.DeepEqual(alpha.Sites, alphaAgain.Sites) || !reflect.DeepEqual(alpha.Edges, alphaAgain.Edges) || !reflect.DeepEqual(alpha.Diagnostics, alphaAgain.Diagnostics) {
		t.Fatal("same effective profile did not produce stable graph and diagnostic IDs")
	}

	t.Setenv("DEPGRAPH_PROFILE_CONFIG", `{"go_tags":["beta"]}`)
	beta, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan(beta) error = %v", err)
	}
	if alpha.Profile.ID == beta.Profile.ID {
		t.Fatalf("distinct tags shared a profile ID: %s", alpha.Profile.ID)
	}

	betaNodes := map[string]Node{}
	for _, node := range beta.Nodes {
		betaNodes[node.Kind+"\x00"+node.Locator] = node
	}
	wantScopedKinds := map[string]bool{
		"package_instance": false, "module": false, "build_unit": false, "file": false,
		"external_system": false, "unknown_target": false,
	}
	for _, node := range alpha.Nodes {
		other, ok := betaNodes[node.Kind+"\x00"+node.Locator]
		if !ok {
			t.Fatalf("profile changed logical node inventory: %+v", node)
		}
		if node.Kind == "workspace" {
			if node.ID != other.ID {
				t.Fatalf("workspace identity must remain profile-independent: alpha=%s beta=%s", node.ID, other.ID)
			}
			continue
		}
		if node.ID == other.ID {
			t.Fatalf("profile-scoped %s node reused ID %s", node.Kind, node.ID)
		}
		if _, tracked := wantScopedKinds[node.Kind]; tracked {
			wantScopedKinds[node.Kind] = true
		}
	}
	for kind, found := range wantScopedKinds {
		if !found {
			t.Fatalf("profile fixture did not exercise scoped node kind %q: %+v", kind, alpha.Nodes)
		}
	}

	betaSites := map[string]Site{}
	for _, site := range beta.Sites {
		key := site.Kind + "\x00" + site.Specifier + "\x00" + site.Evidence[0].Path + "\x00" + strconv.Itoa(site.Evidence[0].StartLine)
		betaSites[key] = site
	}
	for _, site := range alpha.Sites {
		key := site.Kind + "\x00" + site.Specifier + "\x00" + site.Evidence[0].Path + "\x00" + strconv.Itoa(site.Evidence[0].StartLine)
		other, ok := betaSites[key]
		if !ok || site.ID == other.ID || site.ProfileID == other.ProfileID {
			t.Fatalf("dependency site was not scoped to its effective profile: alpha=%+v beta=%+v", site, other)
		}
	}
	alphaEdgeIDs := map[string]bool{}
	for _, edge := range alpha.Edges {
		alphaEdgeIDs[edge.ID] = true
	}
	for _, edge := range beta.Edges {
		if alphaEdgeIDs[edge.ID] {
			t.Fatalf("edge ID was reused across effective profiles: %s", edge.ID)
		}
	}
	alphaDiagnosticIDs := map[string]bool{}
	for _, diagnostic := range alpha.Diagnostics {
		alphaDiagnosticIDs[diagnostic.ID] = true
	}
	for _, diagnostic := range beta.Diagnostics {
		if alphaDiagnosticIDs[diagnostic.ID] {
			t.Fatalf("diagnostic ID was reused across effective profiles: %s", diagnostic.ID)
		}
	}

	linuxProfile := goProfileID("linux", "amd64", "0", []string{"alpha"}, "rta-cha", "complete", "snapshot-a")
	darwinProfile := goProfileID("darwin", "amd64", "0", []string{"alpha"}, "rta-cha", "complete", "snapshot-a")
	if profileScopedID("file", "workspace", linuxProfile, "example.com/profiled", "main.go") == profileScopedID("file", "workspace", darwinProfile, "example.com/profiled", "main.go") {
		t.Fatal("host target changes did not affect a profile-scoped file ID")
	}
}

func TestScanIsStableAcrossRootLocations(t *testing.T) {
	source := fixtureRoot(t)
	rootA := filepath.Join(t.TempDir(), "checkout-a")
	rootB := filepath.Join(t.TempDir(), "unrelated", "checkout-b")
	copyTree(t, source, rootA)
	copyTree(t, source, rootB)

	a, err := Scan(rootA)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Scan(rootB)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Nodes, b.Nodes) || !reflect.DeepEqual(a.Sites, b.Sites) || !reflect.DeepEqual(a.Edges, b.Edges) || !reflect.DeepEqual(a.Coverage, b.Coverage) {
		aJSON, _ := json.MarshalIndent(a, "", "  ")
		bJSON, _ := json.MarshalIndent(b, "", "  ")
		t.Fatalf("graph changed across checkout paths\nA=%s\nB=%s", aJSON, bJSON)
	}
}

func TestScanScopesDuplicateModulePathsToRepositoryModuleInstance(t *testing.T) {
	rootA := filepath.Join(t.TempDir(), "checkout-a")
	rootB := filepath.Join(t.TempDir(), "unrelated", "checkout-b")
	writeDuplicateModulePathFixture(t, rootA)
	writeDuplicateModulePathFixture(t, rootB)

	first, err := Scan(rootA)
	if err != nil {
		t.Fatalf("Scan(first) error = %v", err)
	}
	again, err := Scan(rootA)
	if err != nil {
		t.Fatalf("Scan(again) error = %v", err)
	}
	otherCheckout, err := Scan(rootB)
	if err != nil {
		t.Fatalf("Scan(other checkout) error = %v", err)
	}

	assertDuplicateModulePathGraph(t, first)
	if !reflect.DeepEqual(first.Nodes, again.Nodes) ||
		!reflect.DeepEqual(first.Sites, again.Sites) ||
		!reflect.DeepEqual(first.Edges, again.Edges) ||
		!reflect.DeepEqual(first.Coverage, again.Coverage) {
		t.Fatal("duplicate-module graph changed on a repeated scan")
	}
	if !reflect.DeepEqual(first.Nodes, otherCheckout.Nodes) ||
		!reflect.DeepEqual(first.Sites, otherCheckout.Sites) ||
		!reflect.DeepEqual(first.Edges, otherCheckout.Edges) ||
		!reflect.DeepEqual(first.Coverage, otherCheckout.Coverage) {
		t.Fatal("duplicate-module graph changed across checkout paths")
	}

	canonicalGraph, err := json.Marshal(struct {
		Nodes []Node
		Sites []Site
		Edges []Edge
	}{first.Nodes, first.Sites, first.Edges})
	if err != nil {
		t.Fatal(err)
	}
	for _, hostPath := range []string{rootA, rootB, os.TempDir(), os.Getenv("GOCACHE")} {
		if hostPath != "" && bytes.Contains(canonicalGraph, []byte(hostPath)) {
			t.Fatalf("canonical graph leaked host path %q", hostPath)
		}
	}
	if first.Coverage.ProjectCodeExecuted {
		t.Fatal("duplicate-module safe scan reported project code execution")
	}
}

func assertDuplicateModulePathGraph(t *testing.T, result Result) {
	t.Helper()
	nodesByID := make(map[string]Node, len(result.Nodes))
	moduleInstances := map[string]string{}
	packages := map[string]string{}
	subpackages := map[string]string{}
	files := map[string]string{}
	for _, node := range result.Nodes {
		nodesByID[node.ID] = node
		switch {
		case node.Kind == "package_instance" && strings.HasPrefix(node.Locator, "gomod:example.test/shared"):
			moduleInstances[node.Properties["relative_dir"].(string)] = node.ID
		case node.Kind == "module" && node.Locator == "go-package:example.test/shared":
			packages[node.Properties["relative_dir"].(string)] = node.ID
		case node.Kind == "module" && node.Locator == "go-package:example.test/shared/sub":
			manifest := node.Properties["manifest_path"].(string)
			moduleDir := strings.TrimSuffix(filepath.ToSlash(manifest), "/go.mod")
			subpackages[moduleDir] = node.ID
		case node.Kind == "file" && strings.HasPrefix(node.Locator, "file:"):
			files[strings.TrimPrefix(node.Locator, "file:")] = node.ID
		}
	}
	if len(moduleInstances) != 2 || len(packages) != 2 || len(subpackages) != 2 {
		t.Fatalf("duplicate modules were not kept distinct: instances=%v packages=%v subpackages=%v", moduleInstances, packages, subpackages)
	}
	if packages["one"] == packages["two"] {
		t.Fatalf("duplicate module packages shared ID %q", packages["one"])
	}
	if subpackages["one"] == subpackages["two"] {
		t.Fatalf("duplicate module subpackages shared ID %q", subpackages["one"])
	}

	hasEdge := func(source, target string) bool {
		for _, edge := range result.Edges {
			if edge.Kind == "contains" && edge.Source == source && edge.Target == target {
				return true
			}
		}
		return false
	}
	buildUnits := map[string]string{}
	for _, relativeDir := range []string{"one", "two"} {
		packageID := packages[relativeDir]
		if !hasEdge(moduleInstances[relativeDir], packageID) {
			t.Fatalf("module %q does not contain its package", relativeDir)
		}
		if !hasEdge(moduleInstances[relativeDir], subpackages[relativeDir]) {
			t.Fatalf("module %q does not contain its subpackage", relativeDir)
		}
		for _, edge := range result.Edges {
			if edge.Kind != "contains" || edge.Source != packageID || nodesByID[edge.Target].Kind != "build_unit" {
				continue
			}
			if buildUnits[relativeDir] != "" {
				t.Fatalf("module %q emitted duplicate normal build units", relativeDir)
			}
			buildUnits[relativeDir] = edge.Target
		}
		if buildUnits[relativeDir] == "" {
			t.Fatalf("module %q emitted no build unit", relativeDir)
		}
		for _, name := range []string{"shared.go", "extra.go"} {
			path := filepath.ToSlash(filepath.Join(relativeDir, name))
			if !hasEdge(buildUnits[relativeDir], files[path]) {
				t.Fatalf("build unit for %q does not contain %s", relativeDir, path)
			}
		}

		subpackageID := subpackages[relativeDir]
		var subpackageBuildUnit string
		for _, edge := range result.Edges {
			if edge.Kind == "contains" && edge.Source == subpackageID && nodesByID[edge.Target].Kind == "build_unit" {
				if subpackageBuildUnit != "" {
					t.Fatalf("module %q emitted duplicate subpackage build units", relativeDir)
				}
				subpackageBuildUnit = edge.Target
			}
		}
		subPath := filepath.ToSlash(filepath.Join(relativeDir, "sub", "token.go"))
		if subpackageBuildUnit == "" || !hasEdge(subpackageBuildUnit, files[subPath]) {
			t.Fatalf("subpackage build unit for %q does not contain %s", relativeDir, subPath)
		}

		importPath := filepath.ToSlash(filepath.Join(relativeDir, "extra.go"))
		matchedImport := false
		for _, site := range result.Sites {
			if site.Source != files[importPath] || site.Kind != "import" || site.Specifier != "example.test/shared/sub" {
				continue
			}
			matchedImport = true
			if site.ResolutionStatus != "resolved" || !reflect.DeepEqual(site.TargetIDs, []string{subpackageID}) {
				t.Fatalf("module %q import crossed module instances: %+v", relativeDir, site)
			}
		}
		if !matchedImport {
			t.Fatalf("module %q emitted no local subpackage import", relativeDir)
		}
	}
	if buildUnits["one"] == buildUnits["two"] {
		t.Fatalf("duplicate module build units shared ID %q", buildUnits["one"])
	}
}

func TestScanDoesNotTraverseGoWorkPathOutsideRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "go.work"), "go 1.23\nuse ../outside\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n")
	writeTestFile(t, filepath.Join(outside, "go.mod"), "module outside.example/module\ngo 1.23\n")
	writeTestFile(t, filepath.Join(outside, "outside.go"), "package outside\n")

	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range result.Nodes {
		if strings.Contains(node.Locator, "outside.example") {
			t.Fatalf("outside workspace was traversed: %+v", node)
		}
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		found = found || diagnostic.Code == "path_confinement"
	}
	if !found {
		t.Fatal("missing path confinement diagnostic")
	}
}

func TestEmbedCannotReintroduceExcludedGoSources(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nimport _ \"embed\"\n//go:embed data/*.go\nvar data string\n")
	writeTestFile(t, filepath.Join(root, "data", "hide.go"), "package data\nfunc Hidden() {}\n")
	result, err := scan(root, &repositoryInventory{paths: []string{"main.go"}, excludedPaths: []string{"data/hide.go"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSiteStatus(t, result.Sites, "embed", "data/*.go", "unresolved")
}

func TestExplicitExcludesReachEmbedDataInGeneratedDirectories(t *testing.T) {
	// ルートのパスに glob の記号があっても、展開するのは指示のパターンだけにする。
	root := filepath.Join(t.TempDir(), "repo[1]")
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/visible\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nimport \"embed\"\n//go:embed target/*.txt\nvar Data embed.FS\n")
	writeTestFile(t, filepath.Join(root, "target", "keep.txt"), "keep")
	writeTestFile(t, filepath.Join(root, "target", "hide.txt"), "hidden")
	file := filepath.Join(t.TempDir(), "inventory.json")
	writeTestFile(t, file, `{"contract_version":"depgraph-repository-file-inventory-v1","paths":["go.mod","main.go"],"excluded_paths":["target/hide.txt"]}`)
	inventory, err := readRepositoryInventory(file)
	if err != nil {
		t.Fatal(err)
	}
	result, err := scan(root, inventory, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSiteStatus(t, result.Sites, "embed", "target/*.txt", "resolved")
	properties := result.Profile.Properties
	if properties["go_packages_status"] != "loaded" || properties["go_packages_embed_files"] != "1" {
		t.Fatalf("unexpected Go loader inputs: %+v diagnostics=%+v", properties, result.Diagnostics)
	}
	data, err := json.Marshal(result)
	if err != nil || !bytes.Contains(data, []byte("target/keep.txt")) || bytes.Contains(data, []byte("hide.txt")) {
		t.Fatalf("excluded embed data entered the graph: %v %s", err, data)
	}
}

func TestEmbedSkipsVersionControlDirectories(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/visible\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nimport \"embed\"\n//go:embed all:data\n//go:embed * .git/config\nvar Data embed.FS\n")
	writeTestFile(t, filepath.Join(root, ".git", "config"), "root metadata")
	writeTestFile(t, filepath.Join(root, "data", ".keep"), "keep")
	writeTestFile(t, filepath.Join(root, "data", "nested", ".git", "config"), "nested metadata")
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	assertSiteStatus(t, result.Sites, "embed", "all:data", "resolved")
	assertSiteStatus(t, result.Sites, "embed", ".git/config", "unresolved")
	assertSiteStatus(t, result.Sites, "embed", "*", "candidates")
	for _, node := range result.Nodes {
		if strings.Contains(node.Locator, ".git/") {
			t.Fatalf("embed exposed version control data: %+v", node)
		}
	}
}

// Rust の go_embed.rs と同じ表。キャッシュキーとグラフの対象を一致させる。
func TestEmbedDirectiveTokensMatchCacheKeyRules(t *testing.T) {
	for source, expected := range map[string]int{
		"//go:embed a":                                     1,
		"\t//go:embed a\r\n":                               1,
		"x := `\n//go:embed no\n`\n//go:embed a":           1,
		"/*\n//go:embed no\n*/\n//go:embed a":              1,
		"x := \"`\"\n//go:embed a\ny := \"`\"":             1,
		"x := \"\\\"/*\"\n//go:embed a":                    1,
		"x := '`'\n//go:embed a":                           1,
		"x := '\\''; y := '\\\\'; z := '\"'\n//go:embed a": 1,
		"// `\n//go:embed a":                               1,
		"// /*\n//go:embed a":                              1,
		"x := \"open\n//go:embed a":                        1,
		"x := `open\n//go:embed no":                        0,
		"/* open\n//go:embed no":                           0,
		"x := 1 //go:embed no":                             0,
		"/*\n*/ //go:embed no":                             0,
		"`\n` //go:embed no":                               0,
		"//go:embedded no":                                 0,
		"//go:embed":                                       1,
	} {
		if directives := goEmbedDirectives([]byte(source)); len(directives) != expected {
			t.Errorf("%q: got %+v, want %d directives", source, directives, expected)
		}
	}
}

func TestEmbedSymlinkCannotReachVersionControl(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/visible\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nimport \"embed\"\n//go:embed metadata/config metadata/* nested/*.txt real/*.txt .GIT/config\nvar Data embed.FS\n")
	writeTestFile(t, filepath.Join(root, ".git", "config"), "root metadata")
	writeTestFile(t, filepath.Join(root, ".git", "info", "secret.txt"), "root metadata")
	writeTestFile(t, filepath.Join(root, "assets", "keep.txt"), "keep")
	for link, target := range map[string]string{"metadata": ".git", "nested": filepath.Join(".git", "info"), "real": "assets"} {
		if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, link)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{"metadata/config", "metadata/*", "nested/*.txt", ".GIT/config"} {
		assertSiteStatus(t, result.Sites, "embed", pattern, "unresolved")
	}
	// ルート内の通常のディレクトリへのリンクは、これまでどおり展開する。
	assertSiteStatus(t, result.Sites, "embed", "real/*.txt", "resolved")
}

func TestEmbedDirectivesFollowGoTokens(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.test/visible\n\ngo 1.26.1\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package app\nimport _ \"embed\"\nvar text = `\n//go:embed raw.txt\n`\n/*\n//go:embed block.txt\n*/\nvar quote = '\"' //go:embed trailing.txt\n//go:embedded other.txt\n//line renamed.go:100\n\t//go:embed real.txt\nvar data string\n")
	for _, name := range []string{"raw.txt", "block.txt", "trailing.txt", "other.txt", "real.txt"} {
		writeTestFile(t, filepath.Join(root, name), name)
	}
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	var embeds []Site
	for _, site := range result.Sites {
		if site.Kind == "embed" {
			embeds = append(embeds, site)
		}
	}
	if len(embeds) != 1 || embeds[0].Specifier != "real.txt" || embeds[0].ResolutionStatus != "resolved" {
		t.Fatalf("unexpected embed sites: %+v", embeds)
	}
	if len(embeds[0].Evidence) == 0 || embeds[0].Evidence[0].StartLine != 12 {
		t.Fatalf("embed evidence does not use the physical line: %+v", embeds[0].Evidence)
	}
}

func TestEmbedSymlinkCannotEscapeRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/safe\ngo 1.26\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package safe\nimport _ \"embed\"\n//go:embed linked/*.txt\nvar content string\n")
	writeTestFile(t, filepath.Join(outside, "secret.txt"), "secret\n")
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	assertSiteStatus(t, result.Sites, "embed", "linked/*.txt", "unresolved")
	for _, node := range result.Nodes {
		if strings.Contains(node.Locator, "secret.txt") {
			t.Fatalf("embed traversal exposed an out-of-root file: %+v", node)
		}
	}
}

func TestIssue591FileNodesRecordRepositoryRelativePath(t *testing.T) {
	root := t.TempDir()
	// A nested module keeps the module-relative and repository-relative paths
	// apart, so the test catches a path recorded relative to go.mod.
	writeTestFile(t, filepath.Join(root, "svc", "go.mod"), "module example.com/svc\ngo 1.26\n")
	writeTestFile(t, filepath.Join(root, "svc", "main.go"), "package svc\nimport _ \"embed\"\n//go:embed assets/data.txt\nvar data string\nfunc bridge()\n")
	writeTestFile(t, filepath.Join(root, "svc", "main_test.go"), "package svc\n")
	writeTestFile(t, filepath.Join(root, "svc", "bridge.s"), "TEXT ·bridge(SB),$0-0\n\tRET\n")
	writeTestFile(t, filepath.Join(root, "svc", "assets", "data.txt"), "payload\n")

	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]Node{}
	for _, node := range result.Nodes {
		if rel, ok := strings.CutPrefix(node.Locator, "file:"); ok {
			files[rel] = node
		}
	}
	for _, rel := range []string{"svc/main.go", "svc/main_test.go", "svc/bridge.s", "svc/assets/data.txt"} {
		node, ok := files[rel]
		if !ok {
			t.Fatalf("missing file node %s: %v", rel, sortedNodeLocators(files))
		}
		if node.Kind != "file" {
			t.Fatalf("%s kind = %q, want file", rel, node.Kind)
		}
	}
	// core health (hotspot location and churn, path prefixes, unused-file
	// locations) reads the path from properties only; without `path` the
	// hotspot falls back to manifest_path and binds the file to go.mod.
	for rel, node := range files {
		if got := node.Properties["path"]; got != rel {
			t.Fatalf("%s path property = %#v, want %q: %+v", rel, got, rel, node.Properties)
		}
	}
	if files["svc/bridge.s"].Properties["assembly"] != true {
		t.Fatalf("assembly file node lost its marker: %+v", files["svc/bridge.s"].Properties)
	}
	if files["svc/assets/data.txt"].Properties["embedded"] != true {
		t.Fatalf("embedded file node lost its marker: %+v", files["svc/assets/data.txt"].Properties)
	}
	// manifest_path stays: dependency health resolves the owning go.mod from it.
	for _, rel := range []string{"svc/main.go", "svc/bridge.s"} {
		if got := files[rel].Properties["manifest_path"]; got != "svc/go.mod" {
			t.Fatalf("%s manifest_path = %#v, want svc/go.mod", rel, got)
		}
	}
}

func sortedNodeLocators(nodes map[string]Node) []string {
	locators := make([]string, 0, len(nodes))
	for rel := range nodes {
		locators = append(locators, rel)
	}
	sort.Strings(locators)
	return locators
}

func TestManifestAndSourceSymlinksCannotEscapeCanonicalRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	outside := filepath.Join(parent, "outside")
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(root, "go.mod"), "module example.com/safe\ngo 1.26\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package safe\n")
	writeTestFile(t, filepath.Join(root, "nested", "inside.go"), "package nested\n")
	writeTestFile(t, filepath.Join(outside, "secret.mod"), "module outside.example/derived-prefix\ngo 1.26\n")
	writeTestFile(t, filepath.Join(outside, "secret.work"), "go 1.26\nuse .\n")
	writeTestFile(t, filepath.Join(outside, "secret.go"), "package outsidesecret\n")
	if err := os.Symlink(filepath.Join(outside, "secret.mod"), filepath.Join(root, "nested", "go.mod")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.work"), filepath.Join(root, "go.work")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.go"), filepath.Join(root, "linked.go")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range result.Nodes {
		serialized, _ := json.Marshal(node)
		if strings.Contains(string(serialized), "outside.example") || strings.Contains(string(serialized), "outsidesecret") {
			t.Fatalf("out-of-root symlink content influenced the graph: %s", serialized)
		}
		if node.Kind == "workspace" {
			if enabled, _ := node.Properties["go_work"].(bool); enabled {
				t.Fatalf("out-of-root go.work symlink was treated as workspace metadata: %+v", node)
			}
		}
	}
	confinementDiagnostics := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "path_confinement" {
			confinementDiagnostics++
		}
	}
	if confinementDiagnostics < 2 {
		t.Fatalf("expected confinement diagnostics for go.mod and go.work symlinks: %+v", result.Diagnostics)
	}
	skipped := map[string]FileCompletion{}
	for _, completion := range result.Files {
		if completion.Skipped {
			skipped[completion.Path] = completion
		}
	}
	for _, path := range []string{
		"__depgraph_skipped__/nested/go.mod",
		"__depgraph_skipped__/go.work",
		"__depgraph_skipped__/linked.go",
	} {
		completion, ok := skipped[path]
		if !ok {
			t.Fatalf("missing skipped ledger entry for %s: %+v", path, result.Files)
		}
		if completion.DiscoveredSites != 1 || completion.EmittedSites != 0 || completion.SkippedSites != 1 || completion.Reason == "" {
			t.Fatalf("invalid skipped ledger entry for %s: %+v", path, completion)
		}
	}
	if result.Coverage.FilesSkipped < 3 || slices.Contains(result.Coverage.Completeness, "syntax-complete") {
		t.Fatalf("confinement skips did not make coverage incomplete: %+v", result.Coverage)
	}
	var output bytes.Buffer
	if err := Emit(&output, "symlink-confinement", result); err != nil {
		t.Fatal(err)
	}
	for lineNumber, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("invalid event line %d: %v", lineNumber+1, err)
		}
		if path, _ := event["path"].(string); path == "nested/go.mod" || path == "go.work" || path == "linked.go" {
			t.Fatalf("unsafe symlink path leaked into protocol event: %s", line)
		}
		if diagnostic, _ := event["diagnostic"].(map[string]any); diagnostic != nil {
			if path, _ := diagnostic["path"].(string); path == "nested/go.mod" || path == "go.work" || path == "linked.go" {
				t.Fatalf("unsafe symlink path leaked into diagnostic event: %s", line)
			}
		}
	}
}

func TestConditionCanonicalOrdering(t *testing.T) {
	condition, _, err := parseBuildCondition([]byte("//go:build z || (b && a)\n\npackage p\n"))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(condition)
	if string(encoded) != `{"op":"any","conditions":[{"op":"all","conditions":[{"op":"defined","key":"go.build_tag:a"},{"op":"defined","key":"go.build_tag:b"}]},{"op":"defined","key":"go.build_tag:z"}]}` {
		t.Fatalf("unexpected canonical condition: %s", encoded)
	}
}

func TestBuildConditionFromFilename(t *testing.T) {
	condition, text, ok := buildConditionFromFilename("client_windows_amd64_test.go")
	if !ok || text != "amd64 && windows" || condition.Op != "all" || len(condition.Conditions) != 2 {
		t.Fatalf("unexpected filename condition: ok=%v text=%q condition=%+v", ok, text, condition)
	}
	if _, _, ok := buildConditionFromFilename("client_custom.go"); ok {
		t.Fatal("custom suffix must not be treated as an implicit platform constraint")
	}
}

func assertSiteStatus(t *testing.T, sites []Site, kind, specifier, status string) {
	t.Helper()
	for _, site := range sites {
		if site.Kind == kind && site.Specifier == specifier && site.ResolutionStatus == status {
			if len(site.TargetIDs) == 0 || len(site.Evidence) == 0 {
				t.Fatalf("site lacks target or evidence: %+v", site)
			}
			return
		}
	}
	t.Fatalf("missing %s site %q with status %s", kind, specifier, status)
}

func findSite(sites []Site, kind, specifier string) *Site {
	for index := range sites {
		if sites[index].Kind == kind && sites[index].Specifier == specifier {
			return &sites[index]
		}
	}
	return nil
}

func conditionDefines(condition Condition, key string) bool {
	if condition.Op == "defined" && condition.Key == key {
		return true
	}
	for _, child := range condition.Conditions {
		if conditionDefines(child, key) {
			return true
		}
	}
	return condition.Condition != nil && conditionDefines(*condition.Condition, key)
}

func conditionNegates(condition Condition, key string) bool {
	if condition.Op == "not" && condition.Condition != nil && conditionDefines(*condition.Condition, key) {
		return true
	}
	for _, child := range condition.Conditions {
		if conditionNegates(child, key) {
			return true
		}
	}
	return false
}

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", "workspace"))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func copyTree(t *testing.T, source, destination string) {
	t.Helper()
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeDuplicateModulePathFixture(t *testing.T, root string) {
	t.Helper()
	for _, relativeDir := range []string{"one", "two"} {
		moduleRoot := filepath.Join(root, relativeDir)
		writeTestFile(t, filepath.Join(moduleRoot, "go.mod"), "module example.test/shared\n\ngo 1.26\n")
		writeTestFile(t, filepath.Join(moduleRoot, "shared.go"), "package shared\n\ntype Shared struct{}\n")
		writeTestFile(t, filepath.Join(moduleRoot, "extra.go"), "package shared\n\nimport \"example.test/shared/sub\"\n\nfunc Value() sub.Token { return sub.New() }\n")
		writeTestFile(t, filepath.Join(moduleRoot, "sub", "token.go"), "package sub\n\ntype Token struct{}\n\nfunc New() Token { return Token{} }\n")
	}
}

func sortedStrings(values map[string]bool) []string {
	result := make([]string, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

// Issue #810: the protocol rejects a stream that reuses a diagnostic ID for
// different content, so findings that share a message need one ID per line.
func TestScanGivesRepeatedDiagnosticsDistinctIDs(t *testing.T) {
	const goMod = "module example.com/app\n\ngo 1.26\n"
	tests := map[string]struct {
		goMod, goWork, source, code string
		lines                       []int
	}{
		"go:generate lines": {
			source: "//go:generate tool -type=A\n//go:generate tool -type=B\n",
			code:   "go_generate_not_executed", lines: []int{3, 4},
		},
		"identical go:generate lines": {
			source: "//go:generate tool\n//go:generate tool\n",
			code:   "go_generate_not_executed", lines: []int{3, 4},
		},
		"go.mod unknown block": {
			goMod: "\nfuture (\n\texample.com/app/a\n\texample.com/app/b\n)\n",
			code:  "go_mod_unsupported_directive", lines: []int{6, 7},
		},
		"go.mod unknown lines": {
			goMod: "\nfuture v1.0.0\nfuture v1.0.1\n",
			code:  "go_mod_unsupported_directive", lines: []int{5, 6},
		},
		"go.mod unmatched parentheses": {
			goMod: "\n)\n)\n",
			code:  "go_mod_section", lines: []int{5, 6},
		},
		"go.mod malformed requirements": {
			goMod: "\nrequire (\n\texample.com/x\n\texample.com/y\n)\n",
			code:  "go_mod_require", lines: []int{6, 7},
		},
		"go.work unknown block": {
			goWork: "go 1.26\n\nuse .\n\nfuture (\n\tpanicnil=1\n\tasynctimerchan=0\n)\n",
			code:   "go_work_unsupported_directive", lines: []int{6, 7},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "go.mod"), goMod+test.goMod)
			writeTestFile(t, filepath.Join(root, "app.go"), "package app\n\n"+test.source)
			if test.goWork != "" {
				writeTestFile(t, filepath.Join(root, "go.work"), test.goWork)
			}
			result, err := Scan(root)
			if err != nil {
				t.Fatalf("Scan() error = %v", err)
			}
			byID := map[string]Diagnostic{}
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if previous, repeated := byID[diagnostic.ID]; repeated && !reflect.DeepEqual(previous, diagnostic) {
					t.Fatalf("diagnostics share an ID: %+v and %+v", previous, diagnostic)
				}
				byID[diagnostic.ID] = diagnostic
				if diagnostic.Code == test.code {
					lines = append(lines, diagnostic.Evidence[0].StartLine)
				}
			}
			sort.Ints(lines)
			if !reflect.DeepEqual(lines, test.lines) {
				t.Fatalf("%s lines = %v, want %v", test.code, lines, test.lines)
			}
		})
	}
}

func TestImportedPackagesInIgnoredDirectoriesAreAnalyzed(t *testing.T) {
	for _, directive := range []string{"./static", "static"} {
		t.Run(directive, func(t *testing.T) {
			root := ignoredDirectoryFixture(t, directive)
			result, err := Scan(root)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(result.Coverage.Completeness, "semantic-complete") {
				t.Fatalf("completeness = %v, diagnostics = %+v", result.Coverage.Completeness, result.Diagnostics)
			}
			nodes := map[string]Node{}
			for _, node := range result.Nodes {
				nodes[node.ID] = node
			}
			for _, function := range []string{"myapp/static.F", "myapp/static.g"} {
				site := findSite(result.Sites, "call", function)
				if site == nil || len(site.TargetIDs) != 1 || nodes[site.TargetIDs[0]].Kind == "external_system" {
					t.Fatalf("call of %s = %+v", function, site)
				}
			}
			if site := findSite(result.Sites, "call", "myapp/static/unused.h"); site != nil {
				t.Fatalf("a package that nothing imports was analyzed: %+v", site)
			}
		})
	}
}

func TestPackageScopeLoaderAcceptsIgnoredDirectories(t *testing.T) {
	root := ignoredDirectoryFixture(t, "./static")
	// Only an external test imports this one, so go list has no plain variant.
	writeTestFile(t, filepath.Join(root, "static", "testutil", "testutil.go"), "package testutil\n\nimport \"myapp/p\"\n\nfunc Check() { p.P() }\n")
	writeTestFile(t, filepath.Join(root, "p", "p.go"), "package p\n\nfunc P() {}\n")
	writeTestFile(t, filepath.Join(root, "p", "p_internal_test.go"), "package p\n")
	writeTestFile(t, filepath.Join(root, "p", "p_test.go"), "package p_test\n\nimport (\n\t\"testing\"\n\n\t\"myapp/static/testutil\"\n)\n\nfunc TestP(t *testing.T) { testutil.Check() }\n")
	for target, wantPackages := range map[string]string{"static": "1", "static/testutil": "1", "static/unused": "0"} {
		result := goLoaderScanUnit(t, root, scanOptions{loaderMode: goLoaderModePackage, loaderTargets: []goLoaderTargetSpec{{Dir: target}}})
		if got := result.Profile.Properties["go_loader_target_packages"]; got != wantPackages {
			t.Fatalf("%s: target packages = %s, want %s", target, got, wantPackages)
		}
		wantReferences := map[string]string{"static": "0", "static/testutil": "1", "static/unused": "0"}[target]
		if got := result.Profile.Properties["go_reference_fingerprint_packages"]; got != wantReferences {
			t.Fatalf("%s: fingerprinted references = %s, want %s", target, got, wantReferences)
		}
	}
}

func ignoredDirectoryFixture(t *testing.T, directive string) string {
	t.Helper()
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n\nignore "+directive+"\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nimport \"myapp/static\"\n\nfunc main() { static.F() }\n")
	writeTestFile(t, filepath.Join(root, "static", "static.go"), "package static\n\nfunc F() { g() }\n\nfunc g() {}\n")
	writeTestFile(t, filepath.Join(root, "static", "unused", "unused.go"), "package unused\n\nfunc F() { h() }\n\nfunc h() {}\n")
	return root
}

// The Go command refuses a go.work without a go directive when a member needs a
// version above the implied 1.18.
func TestGoWorkWithoutGoDirectiveRejectsNewerMembers(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.work"), "use ./a\n")
	writeTestFile(t, filepath.Join(root, "a", "go.mod"), "module example.test/a\n\ngo 1.26\n")
	writeTestFile(t, filepath.Join(root, "a", "a.go"), "package a\n")
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(result.Coverage.Completeness, "semantic-complete") || !hasDiagnostic(result.Diagnostics, "go_packages_load_failed") {
		t.Fatalf("completeness = %v, diagnostics = %+v", result.Coverage.Completeness, result.Diagnostics)
	}
}

func TestIndirectRequirementsHaveAReason(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "go.mod"), "module myapp\n\ngo 1.26\n\nrequire example.test/direct v1.0.0\n\nrequire (\n\texample.test/indirect v1.0.0 // indirect\n\texample.test/tight v1.0.0 //indirect\n\texample.test/noted v1.0.0 // indirect; used by x\n\texample.test/mentions v1.0.0 // indirectly used\n)\n")
	writeTestFile(t, filepath.Join(root, "main.go"), "package main\n\nfunc main() {}\n")
	result, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	for specifier, want := range map[string]string{"example.test/direct": "", "example.test/mentions": "", "example.test/indirect": "go_indirect_requirement", "example.test/tight": "go_indirect_requirement", "example.test/noted": "go_indirect_requirement"} {
		site := findSite(result.Sites, "module_requirement", specifier)
		if site == nil || site.Reason != want || site.ResolutionStatus != "external" {
			t.Fatalf("site of %s = %+v, want reason %q", specifier, site, want)
		}
	}
}

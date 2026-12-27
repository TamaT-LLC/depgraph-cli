package worker

import (
	"context"
	"fmt"
	"go/version"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// verifiedGoVersion is the release that builds the shipped worker. go.mod, the
// CI and release workflows, and the core doctor name the same release.
const verifiedGoVersion = "1.27.5"

const (
	goCommandVersionTimeout = 5 * time.Second
	// A wrapper around the Go command can leave a child holding the output open.
	goCommandOutputWait = time.Second
)

// goCommandVersion returns the release of the Go command on PATH, such as
// "go1.27.5", or "" when the command cannot be run in the constrained
// environment of a typed load.
func goCommandVersion(root string) string {
	pathValue, err := safeGoCommandPath(root)
	if err != nil {
		return ""
	}
	environment, err := constrainedGoEnvironment(root, pathValue)
	if err != nil {
		return ""
	}
	defer environment.cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), goCommandVersionTimeout)
	defer cancel()
	return goCommandVersionIn(ctx, environment.NeutralRoot, append(environment.Values, "GOWORK=off"))
}

func goCommandVersionIn(ctx context.Context, directory string, environment []string) string {
	command := exec.CommandContext(ctx, "go", "env", "GOVERSION")
	command.Dir = directory
	command.Env = environment
	command.WaitDelay = goCommandOutputWait
	output, err := command.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

// typedLoadIncomplete reports whether go/packages ran for some module and its
// typed data had to be discarded. A module it never ran for is a fallback too,
// but no other Go command would change that.
func (inventory goPackagesInventory) typedLoadIncomplete() bool {
	return slices.ContainsFunc(inventory.Diagnostics, func(diagnostic Diagnostic) bool {
		switch diagnostic.Code {
		case "go_packages_module_fallback", "go_packages_load_failed", "go_packages_load_timeout":
			return true
		default:
			return false
		}
	})
}

// newerGoCommandDiagnostic explains an incomplete typed load whose standard
// library belongs to a newer Go language version than the worker's go/types.
// go/types rejects syntax it does not know, and the load then reports only
// that the importing package is ill-typed.
func newerGoCommandDiagnostic(goCommand, workerRuntime string) *Diagnostic {
	workerLanguage := version.Lang(workerRuntime)
	if workerLanguage == "" || version.Compare(version.Lang(goCommand), workerLanguage) <= 0 {
		return nil
	}
	return &Diagnostic{
		Code: "go_toolchain_newer_than_worker", Severity: "warning", Recoverable: true,
		Message: fmt.Sprintf("the Go command on PATH is %s, but this worker was built with %s and cannot type-check newer Go syntax, including the standard library's; put a %s release first on PATH or use a depgraph release built with %s or later", goCommand, workerRuntime, workerLanguage, version.Lang(goCommand)),
	}
}

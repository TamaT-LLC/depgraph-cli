package worker

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
)

const repositoryInventoryContractVersion = "depgraph-repository-file-inventory-v1"
const maxRepositoryInventoryBytes = 64 * 1024 * 1024
const maxRepositoryInventoryFiles = 1_000_000

type repositoryInventoryDocument struct {
	ContractVersion string   `json:"contract_version"`
	Paths           []string `json:"paths"`
	ExcludedPaths   []string `json:"excluded_paths,omitempty"`
}

type repositoryInventory struct {
	paths         []string
	pathSet       map[string]struct{}
	excludedPaths []string
}

func (i *repositoryInventory) contains(relative string) bool {
	if i == nil {
		return true
	}
	if i.pathSet != nil {
		_, ok := i.pathSet[relative]
		return ok
	}
	idx := sort.SearchStrings(i.paths, relative)
	return idx < len(i.paths) && i.paths[idx] == relative
}

func (i *repositoryInventory) excluded(relative string) bool {
	if i == nil {
		return false
	}
	idx := sort.SearchStrings(i.excludedPaths, relative)
	return idx < len(i.excludedPaths) && i.excludedPaths[idx] == relative
}

type repositoryFileEntry struct {
	path  string
	entry fs.DirEntry
}

func readRepositoryInventory(file string) (*repositoryInventory, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("read repository inventory: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxRepositoryInventoryBytes {
		return nil, fmt.Errorf("repository inventory file exceeds its closed byte limit")
	}
	handle, err := os.Open(file)
	if err != nil {
		return nil, fmt.Errorf("open repository inventory: %w", err)
	}
	defer handle.Close()
	decoder := json.NewDecoder(io.LimitReader(handle, maxRepositoryInventoryBytes+1))
	decoder.DisallowUnknownFields()
	var document repositoryInventoryDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode repository inventory: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("repository inventory contains trailing data")
	}
	if document.ContractVersion != repositoryInventoryContractVersion {
		return nil, fmt.Errorf("repository inventory contract version is unsupported")
	}
	if len(document.Paths)+len(document.ExcludedPaths) > maxRepositoryInventoryFiles {
		return nil, fmt.Errorf("repository inventory exceeds its closed file-count limit")
	}
	seen := make(map[string]struct{}, len(document.Paths))
	// go:embed は生成ディレクトリも参照できるため、明示除外にはその配下も含まれる。
	// Rust の一覧が走査しないバージョン管理の内部状態は、どちらの一覧にも含めない。
	for index, paths := range [][]string{document.Paths, document.ExcludedPaths} {
		skipped := shouldSkipInventoryDirectory
		if index == 1 {
			skipped = isVersionControlDirectory
		}
		for _, relative := range paths {
			if !fs.ValidPath(relative) || !filepath.IsLocal(relative) || relative == "." || path.Clean(relative) != relative ||
				strings.Contains(relative, "\\") || strings.IndexFunc(relative, unicode.IsControl) >= 0 {
				return nil, fmt.Errorf("repository inventory contains a non-canonical path")
			}
			for _, component := range strings.Split(relative, "/") {
				if skipped(component) {
					return nil, fmt.Errorf("repository inventory contains a generated directory")
				}
			}
			if _, duplicate := seen[relative]; duplicate {
				return nil, fmt.Errorf("repository inventory contains a duplicate path")
			}
			seen[relative] = struct{}{}
		}
	}
	for _, relative := range document.ExcludedPaths {
		delete(seen, relative)
	}
	sort.Strings(document.Paths)
	sort.Strings(document.ExcludedPaths)
	return &repositoryInventory{paths: document.Paths, pathSet: seen, excludedPaths: document.ExcludedPaths}, nil
}

// isVersionControlDirectory は Rust の GENERATED_DIRECTORIES に合わせる。Rust の一覧は
// .bzr を走査するため、ここでは拒否しない。埋め込みでは isVersionControlName が拒否する。
func isVersionControlDirectory(name string) bool {
	switch name {
	case ".git", ".hg", ".svn":
		return true
	default:
		return false
	}
}

// 大文字と小文字を区別しないファイルシステムでは .GIT も同じ場所を指す。
func isVersionControlName(name string) bool {
	for _, known := range []string{".bzr", ".git", ".hg", ".svn"} {
		if strings.EqualFold(name, known) {
			return true
		}
	}
	return false
}

// embedTargetAllowed は、リンクを解決した先がルートの内側にあり、バージョン管理の
// 内部状態ではないことを確かめる。
func embedTargetAllowed(root, candidate string) bool {
	evaluated, err := filepath.EvalSymlinks(candidate)
	if err != nil || !isWithinRoot(root, evaluated) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(relativePath(root, evaluated), "/"), isVersionControlName)
}

// expandEmbedPattern は成分ごとに展開し、ディレクトリの名前を調べる前に境界を確かめる。
// dir に含まれる glob の記号は展開しない。
func expandEmbedPattern(root, dir, pattern string) ([]string, error) {
	if _, err := path.Match(pattern, ""); err != nil {
		return nil, err
	}
	matches := []string{dir}
	if pattern == "." {
		return matches, nil
	}
	for _, part := range strings.Split(pattern, "/") {
		var next []string
		for _, base := range matches {
			if !embedTargetAllowed(root, base) {
				continue
			}
			names := []string{part}
			if strings.ContainsAny(part, "*?[") {
				names = nil
				// 開けないディレクトリは一致なしとして扱う。
				entries, _ := os.ReadDir(base)
				for _, entry := range entries {
					matched, err := path.Match(part, entry.Name())
					if err != nil {
						return nil, err
					}
					if matched {
						names = append(names, entry.Name())
					}
				}
			}
			for _, name := range names {
				candidate := filepath.Join(base, name)
				if isVersionControlName(name) {
					continue
				}
				if _, err := os.Lstat(candidate); err == nil {
					next = append(next, candidate)
				}
			}
		}
		matches = next
	}
	return matches, nil
}

func shouldSkipInventoryDirectory(name string) bool {
	switch name {
	case ".astro", ".cache", ".depgraph", ".git", ".hg", ".next", ".output", ".svn", ".turbo", ".yarn",
		"node_modules", "target":
		return true
	default:
		return false
	}
}

func repositoryFileEntries(root string, inventory *repositoryInventory) ([]repositoryFileEntry, error) {
	return repositoryFileEntriesFiltered(root, inventory, nil)
}

func repositoryFileEntriesFiltered(root string, inventory *repositoryInventory, accept func(relative, base string) bool) ([]repositoryFileEntry, error) {
	if inventory != nil {
		entries := make([]repositoryFileEntry, 0)
		for _, relative := range inventory.paths {
			if accept != nil && !accept(relative, path.Base(relative)) {
				continue
			}
			absolute := filepath.Join(root, filepath.FromSlash(relative))
			info, err := os.Lstat(absolute)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("inspect repository inventory path %s: %w", relative, err)
			}
			if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
				continue
			}
			entries = append(entries, repositoryFileEntry{
				path:  absolute,
				entry: fs.FileInfoToDirEntry(info),
			})
		}
		return entries, nil
	}

	var entries []repositoryFileEntry
	err := filepath.WalkDir(root, func(candidate string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() && candidate != root && shouldSkipDirectory(entry.Name()) {
			return filepath.SkipDir
		}
		if !entry.IsDir() {
			if accept != nil && !accept(relativePath(root, candidate), entry.Name()) {
				return nil
			}
			entries = append(entries, repositoryFileEntry{path: candidate, entry: entry})
		}
		return nil
	})
	return entries, err
}

func pathInSkippedDirectory(relative string) bool {
	slash := strings.LastIndexByte(relative, '/')
	if slash < 0 {
		return false
	}
	dir := relative[:slash]
	for {
		idx := strings.IndexByte(dir, '/')
		if idx < 0 {
			return shouldSkipDirectory(dir)
		}
		if shouldSkipDirectory(dir[:idx]) {
			return true
		}
		dir = dir[idx+1:]
	}
}

func repositoryFileEntriesForPaths(root string, inventory *repositoryInventory, requested []string) ([]repositoryFileEntry, error) {
	entries := make([]repositoryFileEntry, 0, len(requested))
	for _, relative := range requested {
		if inventory != nil {
			if !inventory.contains(relative) {
				continue
			}
		} else if pathInSkippedDirectory(relative) {
			continue
		}
		absolute := filepath.Join(root, filepath.FromSlash(relative))
		info, err := os.Lstat(absolute)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect repository path %s: %w", relative, err)
		}
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		entries = append(entries, repositoryFileEntry{
			path:  absolute,
			entry: fs.FileInfoToDirEntry(info),
		})
	}
	return entries, nil
}

// Command kyberlift-go-analyzer statically inspects Go source for
// cryptographic API usage and prints a JSON report on stdout.
//
// It only parses source text (go/parser). It never builds, executes or
// downloads the code being scanned.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const analyzerVersion = "0.1.0"
const outputSchemaVersion = "1"

type SkippedFile struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type ParseError struct {
	FilePath string `json:"file_path"`
	Message  string `json:"message"`
}

type ModuleInfo struct {
	GoModPath string   `json:"go_mod_path"`
	Dir       string   `json:"dir"` // relative directory, "." for root
	Module    string   `json:"module"`
	GoVersion string   `json:"go_version"`
	Toolchain string   `json:"toolchain"`
	Godebug   []string `json:"godebug"`
}

type Report struct {
	SchemaVersion   string           `json:"schema_version"`
	Analyzer        string           `json:"analyzer"`
	AnalyzerVersion string           `json:"analyzer_version"`
	AnalyzerRuntime string           `json:"analyzer_runtime"`
	Language        string           `json:"language"`
	Root            string           `json:"root"`
	FilesScanned    int              `json:"files_scanned"`
	Truncated       bool             `json:"truncated"`
	SkippedFiles    []SkippedFile    `json:"skipped_files"`
	SkippedDirs     []SkippedFile    `json:"skipped_dirs"`
	ParseErrors     []ParseError     `json:"parse_errors"`
	Modules         []ModuleInfo     `json:"modules"`
	DebugDirectives []DebugDirective `json:"debug_directives"`
	Findings        []Finding        `json:"findings"`
}

var ignoredDirs = map[string]bool{
	"vendor": true, "node_modules": true, "testdata": true, "third_party": true,
}

type options struct {
	maxFileSize int64
	maxFiles    int
}

func scan(root string, opt options) (*Report, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	rep := &Report{
		SchemaVersion: outputSchemaVersion, Analyzer: "kyberlift-go-analyzer",
		AnalyzerVersion: analyzerVersion, AnalyzerRuntime: runtime.Version(),
		Language: "go", Root: abs,
		SkippedFiles: []SkippedFile{}, SkippedDirs: []SkippedFile{}, ParseErrors: []ParseError{},
		Modules: []ModuleInfo{}, DebugDirectives: []DebugDirective{}, Findings: []Finding{},
	}
	walkErr := filepath.WalkDir(abs, func(p string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(abs, p)
		rel = filepath.ToSlash(rel)
		if err != nil {
			entry := SkippedFile{Path: rel, Reason: "unreadable: " + shortErr(err)}
			if d != nil && d.IsDir() {
				rep.SkippedDirs = append(rep.SkippedDirs, entry)
				return fs.SkipDir
			}
			rep.SkippedFiles = append(rep.SkippedFiles, entry)
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p == abs {
				return nil
			}
			if ignoredDirs[name] || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				rep.SkippedDirs = append(rep.SkippedDirs, SkippedFile{Path: rel, Reason: "ignored directory"})
				return fs.SkipDir
			}
			return nil
		}
		isGo := strings.HasSuffix(name, ".go")
		isMod := name == "go.mod"
		if !isGo && !isMod {
			return nil
		}
		// WalkDir does not follow symlinks; refuse to read through them so a
		// repository cannot point the scanner at files outside its root.
		if d.Type()&fs.ModeSymlink != 0 {
			rep.SkippedFiles = append(rep.SkippedFiles, SkippedFile{Path: rel, Reason: "symlink not followed"})
			return nil
		}
		if !d.Type().IsRegular() {
			rep.SkippedFiles = append(rep.SkippedFiles, SkippedFile{Path: rel, Reason: "not a regular file"})
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			rep.SkippedFiles = append(rep.SkippedFiles, SkippedFile{Path: rel, Reason: "unreadable: " + shortErr(ierr)})
			return nil
		}
		if fi.Size() > opt.maxFileSize {
			rep.SkippedFiles = append(rep.SkippedFiles, SkippedFile{Path: rel,
				Reason: fmt.Sprintf("file larger than limit (%d > %d bytes)", fi.Size(), opt.maxFileSize)})
			return nil
		}
		if isGo && rep.FilesScanned >= opt.maxFiles {
			rep.Truncated = true
			return fs.SkipAll
		}
		src, rerr := os.ReadFile(p)
		if rerr != nil {
			rep.SkippedFiles = append(rep.SkippedFiles, SkippedFile{Path: rel, Reason: "unreadable: " + shortErr(rerr)})
			return nil
		}
		if isMod {
			rep.Modules = append(rep.Modules, parseGoMod(rel, src))
			return nil
		}
		rep.FilesScanned++
		res := analyzeSource(rel, src)
		if res.ParseError != "" {
			rep.ParseErrors = append(rep.ParseErrors, ParseError{FilePath: rel, Message: res.ParseError})
		}
		rep.Findings = append(rep.Findings, res.Findings...)
		rep.DebugDirectives = append(rep.DebugDirectives, res.Directives...)
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].FilePath < rep.Findings[j].FilePath
	})
	return rep, nil
}

// parseGoMod extracts the directives the risk policy needs. It is a small
// line parser on purpose: the analyzer has no third-party dependencies.
func parseGoMod(rel string, src []byte) ModuleInfo {
	mi := ModuleInfo{GoModPath: rel, Dir: filepath.ToSlash(filepath.Dir(rel)), Godebug: []string{}}
	block := ""
	sc := bufio.NewScanner(strings.NewReader(string(src)))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if block != "" {
			if fields[0] == ")" {
				block = ""
			} else if block == "godebug" {
				mi.Godebug = append(mi.Godebug, fields[0])
			}
			continue
		}
		if len(fields) >= 2 && fields[1] == "(" {
			block = fields[0]
			continue
		}
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "module":
			mi.Module = strings.Trim(fields[1], `"`)
		case "go":
			mi.GoVersion = fields[1]
		case "toolchain":
			mi.Toolchain = fields[1]
		case "godebug":
			mi.Godebug = append(mi.Godebug, fields[1])
		}
	}
	return mi
}

func shortErr(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func main() {
	maxSize := flag.Int64("max-file-size", 1<<20, "skip Go files larger than this many bytes")
	maxFiles := flag.Int("max-files", 20000, "stop after scanning this many Go files")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kyberlift-go-analyzer [flags] <directory>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(analyzerVersion)
		return
	}
	if flag.NArg() != 1 || *maxSize <= 0 || *maxFiles <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	rep, err := scan(flag.Arg(0), options{maxFileSize: *maxSize, maxFiles: *maxFiles})
	if err != nil {
		fmt.Fprintln(os.Stderr, "kyberlift-go-analyzer:", err)
		os.Exit(3)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintln(os.Stderr, "kyberlift-go-analyzer:", err)
		os.Exit(3)
	}
}

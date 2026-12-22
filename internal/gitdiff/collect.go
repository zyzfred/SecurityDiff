// Package gitdiff reads bounded snapshots, including untracked files, without
// invoking Git's external diff, checkout, textconv or clean/smudge drivers.
package gitdiff

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // Git object identity only.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"securitydiff/internal/core"
)

const (
	MaxFile  = 2 << 20
	MaxBytes = 96 << 20
	MaxFiles = 16000
)

type Options struct {
	Root, Base  string
	Staged, All bool
	// Include already-dirty files, even if restored to HEAD since turn start.
	Include map[string]bool
	// Only narrows a recheck to the complete original turn. Never used on the first scan.
	Only map[string]bool `json:",omitempty"`
}
type File struct {
	Path          string
	Before, After []byte
	Deleted       bool
}
type Snapshot struct {
	Root, Head, Scope string
	Files             []File
	Skipped           int
	Gaps              core.Gaps
}

func (s *Snapshot) skip(path, reason string) {
	s.Skipped++
	s.Gaps.Add(path, reason)
}

var validRef = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/^~\-]{0,200}$`)
var oid = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

func SafeRoot(name string) (string, error) {
	p, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	p, err = filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	st, e := os.Stat(p)
	if e != nil || !st.IsDir() || filepath.Dir(p) == p {
		return "", errors.New("请选择具体的项目目录")
	}
	return p, nil
}
func Ignore(p string) bool {
	for _, n := range strings.Split(p, "/") {
		switch n {
		case ".git", ".hg", ".svn", ".security-diff", "node_modules", ".pnpm-store", ".yarn", "__pycache__", ".venv", "venv", ".tooling", "vendor", "target", "build", ".next", "dist", "coverage", ".gradle", ".cache", ".idea", ".mypy_cache", ".pytest_cache", "DerivedData":
			return true
		}
	}
	return false
}
func supported(p string) bool {
	if Ignore(p) {
		return false
	}
	n := strings.ToLower(filepath.Base(p))
	if strings.HasPrefix(n, ".env") || strings.HasPrefix(n, "dockerfile") || strings.HasPrefix(n, "requirements") || n == "go.mod" || n == "pipfile" || n == "makefile" || n == "gemfile" || n == "cargo.toml" || n == ".npmrc" || n == "agents.md" {
		return true
	}
	switch strings.ToLower(filepath.Ext(n)) {
	case ".go", ".py", ".pyw", ".rb", ".php", ".scala", ".rs", ".sh", ".bash", ".zsh", ".ps1", ".sql", ".c", ".cpp", ".h", ".cc", ".hpp", ".cs", ".html", ".xml", ".tf", ".tfvars", ".java", ".kt", ".kts", ".swift", ".gradle", ".json", ".jsonl", ".jsonc", ".toml", ".yaml", ".yml", ".lock", ".sum", ".mod", ".txt", ".md", ".mdx", ".mdc", ".rst", ".env", ".properties", ".conf", ".ini", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".mts", ".cts", ".cjs", ".vue", ".svelte", ".dart", ".lua", ".ex", ".exs", ".ipynb", ".plist", ".pem", ".key", ".graphql", ".cfg", ".gemspec", ".csproj", ".fsproj", ".proto":
		return true
	}
	return false
}
func git(ctx context.Context, root string, args ...string) *exec.Cmd {
	exe := "/usr/bin/git"
	if runtime.GOOS == "windows" {
		exe = "git.exe"
	} else if _, err := os.Stat(exe); err != nil {
		exe = "git"
	}
	opts := []string{"--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull, "-c", "gc.auto=0", "-c", "protocol.allow=never", "-c", "core.untrackedCache=false", "-c", "submodule.recurse=false", "-c", "core.preloadIndex=false"}
	c := exec.CommandContext(ctx, exe, append(opts, args...)...)
	// On hosts without /usr/bin/git, reject a project-provided executable
	// even if a development shell has inserted the repository into PATH.
	if !filepath.IsAbs(exe) && c.Err == nil {
		real, e := filepath.EvalSymlinks(c.Path)
		rel, rerr := filepath.Rel(strings.ToLower(root), strings.ToLower(real))
		if e != nil || !filepath.IsAbs(real) || (rerr == nil && filepath.IsLocal(rel)) {
			c.Err = errors.New("需要使用项目目录外的 Git")
		}
	}
	c.Dir = root
	c.Env = []string{"PATH=" + filepath.Dir(c.Path), "LC_ALL=C", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_NO_REPLACE_OBJECTS=1", "GIT_ALLOW_PROTOCOL="}
	return c
}
func query(ctx context.Context, root string, args ...string) ([]byte, error) {
	c := git(ctx, root, args...)
	rd, e := c.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = c.Start(); e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(rd, (16<<20)+1))
	if e != nil || len(b) > 16<<20 {
		_ = c.Process.Kill()
		_ = c.Wait()
		return nil, errors.New("Git 索引超出限制或读取失败")
	}
	return b, c.Wait()
}
func gitRepo(root string) bool {
	for {
		if _, e := os.Lstat(filepath.Join(root, ".git")); e == nil {
			return true
		}
		if filepath.Dir(root) == root {
			return false
		}
		root = filepath.Dir(root)
	}
}

type reader struct {
	ctx  context.Context
	root string
	c    *exec.Cmd
	in   io.WriteCloser
	rd   *bufio.Reader
}

func (r *reader) close() {
	if r.c != nil {
		_ = r.in.Close()
		_ = r.c.Wait()
		r.c = nil
	}
}
func (r *reader) blob(id string) ([]byte, error) {
	if id == "" {
		return nil, nil
	}
	if !oid.MatchString(id) {
		return nil, errors.New("object id")
	}
	if r.c == nil {
		c := git(r.ctx, r.root, "cat-file", "--batch")
		in, err := c.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := c.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err = c.Start(); err != nil {
			return nil, err
		}
		r.c = c
		r.in = in
		r.rd = bufio.NewReader(out)
	}
	if _, e := fmt.Fprintln(r.in, id); e != nil {
		return nil, e
	}
	line, e := r.rd.ReadString('\n')
	fields := strings.Fields(line)
	if e != nil || len(fields) != 3 || fields[0] != id || fields[1] != "blob" {
		return nil, errors.New("object missing")
	}
	n, e := strconv.Atoi(fields[2])
	if e != nil || n < 0 || n > MaxFile {
		_ = r.c.Process.Kill()
		r.close()
		return nil, errSize
	}
	data := make([]byte, n+1)
	if _, e := io.ReadFull(r.rd, data); e != nil {
		return nil, e
	}
	return data[:n], nil
}

var errSize = errors.New("file too large")
var errEncoding = errors.New("binary or invalid UTF-8")

func readReason(err error) string {
	switch err {
	case errSize:
		return "文件超过 2 MiB"
	case nil, errEncoding:
		return "二进制内容或非 UTF-8 文本"
	default:
		return "无法安全读取文件"
	}
}

func clean(data []byte) bool { return bytes.IndexByte(data, 0) < 0 && utf8.Valid(data) }
func current(fs *os.Root, p string) ([]byte, error) {
	// os.Root prevents escapes, but aliases into ignored directories inside
	// the project should not be considered alternate source files either.
	p = filepath.FromSlash(p)
	for parent := filepath.Dir(p); parent != "."; parent = filepath.Dir(parent) {
		info, err := fs.Lstat(parent)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("non-directory parent")
		}
	}
	st, err := fs.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular source file")
	}
	if st.Size() > MaxFile {
		return nil, errSize
	}
	f, e := fs.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if st2, e := f.Stat(); e != nil || !os.SameFile(st, st2) {
		return nil, errors.New("file changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if e != nil {
		return nil, e
	}
	if len(b) > MaxFile {
		return nil, errSize
	}
	if !clean(b) {
		return nil, errEncoding
	}
	return b, nil
}
func gitID(data []byte, size int) string {
	var h hash.Hash = sha1.New()
	if size == 64 {
		h = sha256.New()
	}
	fmt.Fprintf(h, "blob %d%c", len(data), byte(0))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func Collect(ctx context.Context, opts Options) (Snapshot, error) {
	var s Snapshot
	root, err := SafeRoot(opts.Root)
	if err != nil {
		return s, err
	}
	s.Root = root
	fs, err := os.OpenRoot(root)
	if err != nil {
		return s, err
	}
	defer fs.Close()
	paths := selection{}
	if gitRepo(root) {
		if err = s.plan(ctx, opts, fs, paths); err != nil {
			return s, err
		}
	} else {
		if opts.Base != "" || opts.Staged {
			return s, errors.New("此模式需要 Git 仓库")
		}
		s.Scope = "project"
		visited := 0
		err = filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e != nil {
				p, _ := filepath.Rel(root, path)
				s.skip(filepath.ToSlash(p), "无法遍历此路径")
				return nil
			}
			if path == root {
				return nil
			}
			visited++
			if visited > MaxFiles*4 || len(paths) > MaxFiles {
				s.skip("", "达到项目遍历上限")
				return filepath.SkipAll
			}
			if d.IsDir() {
				if Ignore(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				p, _ := filepath.Rel(root, path)
				p = filepath.ToSlash(p)
				if s.accept(p) {
					paths[p] = versionPair{}
				}
			}
			return nil
		})
		if err != nil {
			return s, err
		}
	}
	for p := range opts.Include {
		if _, yes := paths[p]; !yes && s.accept(p) {
			paths[p] = versionPair{}
		}
	}
	// A sorted work list makes truncation and scanning deterministic.
	names := make([]string, 0, len(paths))
	for p := range paths {
		if len(opts.Only) > 0 && !opts.Only[p] {
			continue
		}
		names = append(names, p)
	}
	slices.Sort(names)
	r := reader{ctx: ctx, root: root}
	defer r.close()
	used := 0
	for i, p := range names {
		if e := ctx.Err(); e != nil {
			return s, e
		}
		if used >= MaxBytes || len(s.Files) >= MaxFiles {
			s.Skipped += len(names) - i
			s.Gaps.Add(p, "从此文件起超出快照容量或文件数上限")
			break
		}
		pair := paths[p]
		var data []byte
		var e error
		var del bool
		if opts.Staged {
			del = pair.index == ""
			if pair.base == pair.index && !opts.Include[p] {
				continue
			}
			if !del {
				data, e = r.blob(pair.index)
			}
		} else {
			data, e = current(fs, p)
			del = os.IsNotExist(e)
			if del {
				e = nil
			}
		}
		if e != nil || !clean(data) {
			s.skip(p, readReason(e))
			continue
		}
		if !opts.Staged && !opts.Include[p] {
			if pair.base == "" && del {
				continue
			}
			if !del && pair.base != "" && gitID(data, len(pair.base)) == pair.base {
				continue
			}
		}
		before, e := r.blob(pair.base)
		if e != nil || !clean(before) {
			s.skip(p, "Git 基线 · "+readReason(e))
			continue
		}
		if used+len(data)+len(before) > MaxBytes {
			s.Skipped += len(names) - i
			s.Gaps.Add(p, "从此文件起超出快照容量上限")
			break
		}
		used += len(data) + len(before)
		s.Files = append(s.Files, File{p, before, data, del})
	}
	if ctx.Err() != nil {
		return s, ctx.Err()
	}
	return s, nil
}

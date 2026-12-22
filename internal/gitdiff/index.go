package gitdiff

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"securitydiff/internal/core"
)

type versionPair struct{ base, index string }
type selection map[string]versionPair

func (s *Snapshot) accept(p string) bool {
	if !supported(p) {
		return false
	}
	if !core.LocalPath(p) || !filepath.IsLocal(filepath.FromSlash(p)) {
		s.skip("", "路径不符合安全要求，已隐藏")
		return false
	}
	return true
}

// Compare only trees and index entries. A status/diff-files/smudge operation
// can execute project clean filters for a timestamp-ambiguous worktree file.
// --cached does not compare against files on disk. Keep raw, repo-relative
// names with no rename detection so a rename is a deletion and an addition.
func (s *Snapshot) changedIndex(ctx context.Context, files selection) error {
	raw, err := query(ctx, s.Root, "diff-index", "--cached", "--raw", "--no-abbrev", "--no-renames",
		"--relative", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all", "-z", s.Head, "--", ".")
	if err != nil {
		return errors.New("无法比较 Git 基线与暂存区")
	}
	for len(raw) > 0 {
		meta, rest, ok := bytes.Cut(raw, []byte{0})
		p, next, ok2 := bytes.Cut(rest, []byte{0})
		fields := strings.Fields(string(meta))
		if !ok || !ok2 || len(fields) != 5 || !oid.MatchString(fields[2]) || !oid.MatchString(fields[3]) {
			return errors.New("无法读取 Git 变更元数据")
		}
		raw = next
		name := string(p)
		if !s.accept(name) {
			continue
		}
		pair := versionPair{}
		if strings.HasPrefix(fields[0], ":100") {
			pair.base = fields[2]
		}
		if strings.HasPrefix(fields[1], "100") {
			pair.index = fields[3]
		}
		if fields[4] == "U" || pair.index == "" && fields[1] != "000000" {
			s.skip(name, "Git 索引冲突或不支持的文件类型")
			continue
		}
		if pair.index != pair.base {
			files[name] = pair
		}
	}
	return nil
}

// Git's post-NUL --debug trailer is used only for stat metadata. Parse it
// strictly. If a future Git changes the record format, report incomplete
// coverage rather than silently trusting it or invoking a content filter.
var errIndex = errors.New("无法读取 Git 索引元数据，请检查 Git 版本、权限及仓库状态")

type stamp struct{ sec, ns int64 }
type indexStat struct {
	ctime, mtime stamp
	size         int64
}

func readStat(rd *bufio.Reader) (indexStat, error) {
	var meta indexStat
	for i, prefix := range [...]string{"  ctime: ", "  mtime: ", "  dev: ", "  uid: ", "  size: "} {
		line, err := rd.ReadSlice('\n')
		if err != nil || !bytes.HasPrefix(line, []byte(prefix)) {
			return meta, errIndex
		}
		val := line[len(prefix) : len(line)-1]
		val = bytes.TrimSuffix(val, []byte{'\r'})
		switch i {
		case 0, 1:
			sec, ns, ok := bytes.Cut(val, []byte{':'})
			a, e1 := strconv.ParseUint(string(sec), 10, 32)
			b, e2 := strconv.ParseUint(string(ns), 10, 32)
			if !ok || e1 != nil || e2 != nil || b >= 1000000000 {
				return meta, errIndex
			}
			t := stamp{int64(a), int64(b)}
			if i == 0 {
				meta.ctime = t
			} else {
				meta.mtime = t
			}
		case 4:
			size, _, ok := bytes.Cut(val, []byte("\tflags: "))
			n, e := strconv.ParseUint(string(size), 10, 32)
			if !ok || e != nil {
				return meta, errIndex
			}
			meta.size = int64(n)
		}
	}
	return meta, nil
}

func (m indexStat) matches(st os.FileInfo) bool {
	if !st.Mode().IsRegular() || st.Size() != m.size || m.mtime.sec == 0 {
		return false
	}
	t := st.ModTime()
	if t.Unix() != m.mtime.sec || int64(t.Nanosecond()) != m.mtime.ns {
		return false
	}
	return changeTimeMatches(st, m.ctime)
}

// Stream the index rather than buffering an entire large tree. No tracked
// file contents are requested here. We use '?' for untracked names, which
// have no stat trailer. Git disables path quoting with -z, even in subtrees.
func (s *Snapshot) list(ctx context.Context, opts Options, fs *os.Root, files selection) error {
	checkStats := !opts.Staged && !opts.All && s.Head != ""
	args := []string{"ls-files", "--stage", "--cached", "-t", "-z"}
	if !opts.Staged {
		args = append(args, "--others", "--exclude-standard")
	}
	if checkStats {
		args = append(args, "--debug")
	}
	c := git(ctx, s.Root, append(args, "--", ".")...)
	out, err := c.StdoutPipe()
	if err != nil {
		return errIndex
	}
	if err = c.Start(); err != nil {
		return errIndex
	}
	rd := bufio.NewReaderSize(out, 64<<10)
	err = s.selectEntries(ctx, opts, fs, files, rd, checkStats)
	if err != nil {
		_ = c.Process.Kill()
		_ = c.Wait()
		return err
	}
	if err = c.Wait(); err != nil {
		return errIndex
	}
	return nil
}

func (s *Snapshot) selectEntries(ctx context.Context, opts Options, fs *os.Root, files selection, rd *bufio.Reader, checkStats bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := rd.ReadSlice(0)
		if err == io.EOF && len(raw) == 0 {
			return nil
		}
		if err != nil || len(raw) < 4 || raw[1] != ' ' {
			return errIndex
		}
		tag, record := raw[0], string(raw[2:len(raw)-1])
		if tag == '?' {
			if s.accept(record) {
				if _, exists := files[record]; !exists {
					files[record] = versionPair{}
				}
			}
			continue
		}
		var meta indexStat
		if checkStats {
			meta, err = readStat(rd)
			if err != nil {
				return err
			}
		}
		info, p, ok := strings.Cut(record, "\t")
		mode, tail, _ := strings.Cut(info, " ")
		id, stage, _ := strings.Cut(tail, " ")
		if !ok || !oid.MatchString(id) || stage == "" {
			return errIndex
		}
		if !s.accept(p) {
			continue
		}
		if stage != "0" {
			s.skip(p, "Git 索引冲突")
			continue
		}
		if !strings.HasPrefix(mode, "100") {
			continue
		}
		if _, changed := files[p]; changed {
			continue
		}
		pair := versionPair{index: id}
		if !opts.All && s.Head != "" {
			// An entry not reported by cached diff has the same blob in
			// the index and our chosen base, even for an explicit base ref.
			pair.base = id
			if !opts.Include[p] {
				if opts.Staged {
					continue
				}
				st, e := fs.Lstat(filepath.FromSlash(p))
				if e == nil && meta.matches(st) || tag == 'S' && os.IsNotExist(e) {
					continue
				}
			}
		}
		files[p] = pair
	}
}

func (s *Snapshot) plan(ctx context.Context, opts Options, fs *os.Root, files selection) error {
	s.Scope = "workspace"
	switch {
	case opts.All:
		s.Scope = "project"
	case opts.Staged:
		s.Scope = "staged"
	case opts.Base != "":
		s.Scope = "range"
	}
	ref := opts.Base
	if ref == "" {
		ref = "HEAD"
	}
	if !validRef.MatchString(ref) {
		return errors.New("无效的 Git 基线")
	}
	b, e := query(ctx, s.Root, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if e == nil {
		s.Head = strings.TrimSpace(string(b))
		if !oid.MatchString(s.Head) {
			return errors.New("读取 Git 基线失败")
		}
	} else if opts.Base != "" {
		return errors.New("指定的 Git 基线不存在")
	}
	if !opts.All && s.Head != "" {
		if opts.Staged && len(opts.Include) == 0 {
			return s.changedIndex(ctx, files)
		}
		// The index comparison and the stat walk can safely run in parallel.
		// Cached differences take precedence because they carry the base OID
		// for paths with both staged and unstaged edits.
		change := selection{}
		base := Snapshot{Root: s.Root, Head: s.Head}
		done := make(chan error, 1)
		go func() { done <- base.changedIndex(ctx, change) }()
		err := s.list(ctx, opts, fs, files)
		if e = <-done; e != nil {
			return e
		}
		s.Skipped += base.Skipped
		s.Gaps.Merge(base.Gaps)
		maps.Copy(files, change)
		return err
	}
	return s.list(ctx, opts, fs, files)
}

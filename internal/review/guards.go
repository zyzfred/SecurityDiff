package review

import (
	"bytes"

	"securitydiff/internal/core"
)

// Remember only bounded fingerprints and source coordinates. Neighbouring
// lines distinguish repeated checks without storing route names or arguments.
type guardMark struct {
	Hash, Previous, Next string
	Line, NextLen        int
}

func guardContext(text string) string {
	if text == "" || token.MatchString(text) || assignment.MatchString(text) {
		return ""
	}
	return core.Hash(text)
}

func (f *features) trackGuards(text, previous string, line int) {
	if text == "" {
		return
	}
	if n := len(f.GuardMarks); n > 0 && f.GuardMarks[n-1].Next == "" {
		if h := guardContext(text); h != "" {
			f.GuardMarks[n-1].Next = h
			f.GuardMarks[n-1].NextLen = len(text)
		}
	}
	if !gate.MatchString(text) {
		return
	}
	if f.GuardLine == 0 {
		f.GuardLine = line
	}
	f.Guards++
	if len(f.GuardMarks) >= 200 {
		f.Incomplete = true
		return
	}
	f.GuardMarks = append(f.GuardMarks, guardMark{Hash: core.Hash(text), Previous: guardContext(previous), Line: line})
}

// Retain the conservative "fewer checks" gate. Context can improve location,
// never trigger an alert by itself. Match repeated guards by context first.
func removedGuard(prev, cur *features, after []byte) (int, int) {
	last := 1 + bytes.Count(bytes.TrimSuffix(after, []byte{'\n'}), []byte{'\n'})
	oldLine := max(1, prev.GuardLine)
	if len(prev.GuardMarks) != prev.Guards || len(cur.GuardMarks) != cur.Guards {
		return oldLine, min(oldLine, last)
	}
	oldUsed := make([]bool, len(prev.GuardMarks))
	newUsed := make([]bool, len(cur.GuardMarks))
	for required := 2; required >= 0; required-- {
		for j, newMark := range cur.GuardMarks {
			if newUsed[j] {
				continue
			}
			for i, old := range prev.GuardMarks {
				if oldUsed[i] || old.Hash != newMark.Hash {
					continue
				}
				score := 0
				if old.Next != "" && old.Next == newMark.Next {
					score++
				}
				if old.Previous != "" && old.Previous == newMark.Previous {
					score++
				}
				if score < required {
					continue
				}
				oldUsed[i], newUsed[j] = true, true
				break
			}
		}
	}
	var next string
	var nextLen int
	for i, old := range prev.GuardMarks {
		if !oldUsed[i] {
			oldLine, next = old.Line, old.Next
			nextLen = old.NextLen
			break
		}
	}
	line := min(oldLine, last)
	if next != "" {
		best := last + oldLine
		n := 0
		for l := range bytes.SplitSeq(after, []byte{'\n'}) {
			n++
			s := bytes.TrimSpace(l)
			if len(s) != nextLen || core.Hash(string(s)) != next {
				continue
			}
			distance := max(n-oldLine, oldLine-n)
			if distance < best {
				line, best = n, distance
			}
			if distance == 0 {
				break
			}
		}
	}
	return oldLine, line
}

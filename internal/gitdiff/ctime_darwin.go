package gitdiff

import (
	"os"
	"syscall"
)

func changeTimeMatches(info os.FileInfo, ct stamp) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && ct.sec == st.Ctimespec.Sec && ct.ns == st.Ctimespec.Nsec
}

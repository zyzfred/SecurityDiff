package gitdiff

import (
	"os"
	"syscall"
)

func changeTimeMatches(info os.FileInfo, ct stamp) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && ct.sec == int64(st.Ctim.Sec) && ct.ns == int64(st.Ctim.Nsec)
}

//go:build !linux && !darwin

package gitdiff

import "os"

// Other platforms expose different change-time representations. Trust only
// high-resolution mtime and size. Whole-second stamps are ambiguous.
func changeTimeMatches(info os.FileInfo, _ stamp) bool { return info.ModTime().Nanosecond() != 0 }

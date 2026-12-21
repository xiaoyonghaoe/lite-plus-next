//go:build !linux

package runtime

// DisableTHP is a no-op stub on non-Linux platforms.
func DisableTHP() (bool, error) {
	return false, nil
}

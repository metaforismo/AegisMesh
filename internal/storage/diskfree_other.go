//go:build !darwin && !linux

package storage

import "errors"

// FreeBytes is unavailable on this platform; the watermark stays inactive.
func FreeBytes(string) (uint64, error) {
	return 0, errors.New("storage: free-space probe unsupported on this platform")
}

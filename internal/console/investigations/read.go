package investigations

import (
	"errors"
	"os"

	"github.com/metaforismo/aegismesh/internal/console/stateio"
)

// ReadOpenCount counts investigations that are neither closed nor archived
// without creating, migrating or probing anything. A missing directory means
// annotations are unavailable; an empty existing store counts zero.
func ReadOpenCount(dir string) (*int, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrInvalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := root.Lstat(markerFile + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrInvalid
	}
	body, err := stateio.Read(root, markerFile, stateio.MaxStateBytes)
	count := 0
	if errors.Is(err, os.ErrNotExist) {
		return &count, nil
	}
	if err != nil {
		return nil, err
	}
	items, current, err := decodeMarker(body)
	if err != nil {
		return nil, err
	}
	if current {
		cases, err := root.OpenRoot(casesDir)
		if err != nil {
			return nil, err
		}
		defer cases.Close()
		records, err := loadCases(cases)
		if err != nil {
			return nil, err
		}
		items = map[string]Investigation{}
		for id, item := range records {
			items[id] = item.item
		}
	}
	for _, item := range items {
		if item.Status != "closed" && !item.Archived() {
			count++
		}
	}
	return &count, nil
}

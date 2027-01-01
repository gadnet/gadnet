package disk

import (
	"errors"
	"fmt"
)

type Disk struct {
	ID     string   `json:"id"`
	Path   string   `json:"-"`
	Name   string   `json:"name"`
	Size   int64    `json:"size"`
	Bus    string   `json:"bus"`
	Mounts []string `json:"mounts"`
}

type Handle interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Size() int64
	Sync() error
	DropCache() error
	Quiesce() error
	Close() error
}

var ErrNotFound = errors.New("the card is no longer attached")

func Find(id string) (Disk, error) {
	disks, err := List()
	if err != nil {
		return Disk{}, err
	}
	for _, d := range disks {
		if d.ID == id {
			return d, nil
		}
	}
	return Disk{}, fmt.Errorf("%w (%s)", ErrNotFound, id)
}

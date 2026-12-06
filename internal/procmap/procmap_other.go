//go:build !windows

package procmap

import "errors"

func snapshot() (map[key]uint32, map[uint32]string, error) {
	return nil, nil, errors.New("process attribution is only implemented on Windows")
}

//go:build !linux

package main

import (
	"errors"
	"os"
)

func openPilotSecret(string) (*os.File, error) {
	return nil, errors.New("pilot startup requires Linux owner-only secret-file verification")
}

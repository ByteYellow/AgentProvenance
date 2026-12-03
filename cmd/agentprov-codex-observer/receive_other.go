//go:build !linux

package main

import "errors"

func receive([]string) error { return errors.New("host receipt verification requires Linux") }

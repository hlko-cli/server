//go:build !linux

package main

func dropToServiceUser() error { return nil }

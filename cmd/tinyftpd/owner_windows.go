package main

import "os"

// keepOwner does nothing: access on Windows comes from the folder's ACLs,
// which new files inherit.
func keepOwner(*os.File, string) error { return nil }

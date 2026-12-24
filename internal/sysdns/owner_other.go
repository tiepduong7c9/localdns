//go:build !unix

package sysdns

import "os"

func copyOwner(*os.File, os.FileInfo) {}

//go:build !darwin && !linux

package pin

func ctimeNanos(any) int64 { return 0 }

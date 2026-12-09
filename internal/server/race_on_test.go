//go:build race

package server_test

// raceBuild: under -race every goroutine costs about 0.7 MB that the race
// runtime keeps, so the floods run slower (floodRate).
const raceBuild = true

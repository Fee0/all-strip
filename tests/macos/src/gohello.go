package main

import (
	"fmt"
	"os"
	"runtime"
)

type T struct{ A int }

func main() {
	pc, _, line, _ := runtime.Caller(0)
	fmt.Printf("%s %d %T %v\n", runtime.FuncForPC(pc).Name(), line > 0, T{}, os.Args[1:])
	os.Exit(5)
}

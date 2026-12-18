// Fixture: Go program. The Go runtime reads pclntab (function names, file:line) for stack
// traces, runtime.Caller and garbage collection; all-strip must leave it intact.
package main

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
)

func risky(i int) (r int) {
	defer func() {
		if recover() != nil {
			r = -1
		}
	}()
	v := []int{1, 2, 3}
	return v[i]
}

func main() {
	_, file, line, ok := runtime.Caller(0)
	fmt.Printf("caller ok=%v line=%d base=%s\n", ok, line, file[strings.LastIndex(file, "/")+1:])
	fmt.Printf("risky(1)=%d risky(9)=%d\n", risky(1), risky(9))
	_, hasInfo := debug.ReadBuildInfo()
	fmt.Printf("buildinfo available=%v\n", hasInfo)
	runtime.GC()
	var sb strings.Builder
	for i := 0; i < 1000; i++ {
		sb.WriteString("x")
	}
	fmt.Printf("built %d\n", sb.Len())
	os.Exit(4)
}

// Command atomicrypt manages LUKS2 unlock methods safely. See docs/design.md.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	fmt.Fprintln(os.Stderr, "atomicrypt", version, "- under construction")
	os.Exit(1)
}

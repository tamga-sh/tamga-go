// Command hardware_fingerprint prints the machine's hardware fingerprint as
// "<64-hex fingerprint> <source label>" and nothing else, so the output of
// several SDKs can be compared with diff. When no source is usable it exits
// non-zero and prints the reason for every source to stderr.
//
// Run:
//
//	go run ./examples/hardware_fingerprint -account 00000000-0000-4000-8000-000000000000
//	go run ./examples/hardware_fingerprint -account <uuid> -sources smbios-system-uuid
//	go run ./examples/hardware_fingerprint -account <uuid> -allow-os-install-ids
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/tamga-sh/tamga-go"
)

func main() {
	account := flag.String("account", "", "Tamga account UUID, lowercase hyphenated (required)")
	sources := flag.String("sources", "", "comma-separated sources to pin, in order (default: the platform order)")
	allowOS := flag.Bool("allow-os-install-ids", false, "also accept os-machine-id")
	flag.Parse()
	if *account == "" {
		fmt.Fprintln(os.Stderr, "usage: hardware_fingerprint -account <account-uuid> [-sources a,b] [-allow-os-install-ids]")
		os.Exit(2)
	}

	d := tamga.NewDetector(*account).AllowOSInstallIDs(*allowOS)
	if *sources != "" {
		var pinned []tamga.Source
		for _, s := range strings.Split(*sources, ",") {
			pinned = append(pinned, tamga.Source(strings.TrimSpace(s)))
		}
		d = d.WithSources(pinned...)
	}

	fp, err := d.Detect()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s %s\n", fp.Value(), fp.Source())
}

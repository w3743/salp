// sign-web-app packages a static page using a publisher-owned Ed25519 seed.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/w3743/salp/pkg/pluginhost/webapp"
)

func main() {
	id := flag.String("id", "", "application ID")
	version := flag.String("version", "", "application version (major.minor.patch)")
	name := flag.String("name", "", "display name")
	seedFile := flag.String("seed", "", "file with a hexadecimal 32-byte Ed25519 seed")
	htmlFile := flag.String("html", "", "single UTF-8 HTML file")
	out := flag.String("out", "", "output .salp-web.json file")
	flag.Parse()
	if *out == "" {
		log.Fatal("-out is required")
	}
	seedText, err := os.ReadFile(*seedFile)
	if err != nil {
		log.Fatal(err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedText)))
	if err != nil || len(seed) != ed25519.SeedSize {
		log.Fatal("expected a hexadecimal 32-byte Ed25519 seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	page, err := os.ReadFile(*htmlFile)
	if err != nil {
		log.Fatal(err)
	}
	pkg, err := webapp.Sign(*id, *version, *name, page, key)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		log.Fatal(err)
	}
	_, err = f.Write(pkg)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Publisher key (share separately): %x\n", key.Public())
}

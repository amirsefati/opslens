package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/opslens/opslens/internal/store"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "token":
		token(os.Args[2:])
	case "verify":
		verify(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}
func token(args []string) {
	f := flag.NewFlagSet("token", flag.ExitOnError)
	db := f.String("db", "./data/opslens.db", "SQLite database path")
	label := f.String("label", "agent", "token label")
	ttl := f.Duration("ttl", 15*time.Minute, "token lifetime")
	_ = f.Parse(args)
	s, err := store.Open(*db)
	fatal(err)
	defer s.Close()
	value, err := s.CreateEnrollmentToken(context.Background(), *label, *ttl)
	fatal(err)
	fmt.Println(value)
}
func verify(args []string) {
	f := flag.NewFlagSet("verify", flag.ExitOnError)
	db := f.String("db", "./data/opslens.db", "SQLite database path")
	_ = f.Parse(args)
	s, err := store.Open(*db)
	fatal(err)
	defer s.Close()
	reports, err := s.VerifyIntegrity(context.Background())
	fatal(err)
	b, _ := json.MarshalIndent(reports, "", "  ")
	fmt.Println(string(b))
	for _, r := range reports {
		if !r.Valid {
			os.Exit(1)
		}
	}
}
func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
func usage() { fmt.Fprintln(os.Stderr, "usage: opslensctl token [flags] | verify [flags]") }

package main

// a_flag_is_not_a_value.go — a command line the flag package read differently from how it was written is
// refused before anything is written to disk or asked of a network.
//
// Go's flag package gives a flag that takes a value the NEXT argument, whatever it looks like, and stops at the
// first argument that is not a flag. Found on a deployment walk of a release:
//
//	dsse-install -new-backup-key -backup-key KEYFILE
//
// wrote a backup key to a file named "-backup-key" and reported success;
//
//	dsse-install -restore -dir DIR ...
//
// read "-dir" as the backup to restore from; and
//
//	dsse-install -verify foo -dir DIR ...
//
// ignored -dir and every flag after "foo", then failed on a missing value that had in fact been given. Each of
// these is a command line whose meaning is not what the operator typed, so none of them is acted on.

import (
	"flag"
	"fmt"
	"strings"
)

// refuseMisreadCommandLine returns an error when fs, already parsed, gave a string flag a value that is the
// name of a flag fs defines, or left arguments over after its flags. It returns nil when the command line was
// read as written. It only reads fs, so it is safe to call before anything else happens.
//
// A value that merely begins with "-" is accepted (a file name or a password may), unless it names one of the
// installer's own flags: no path, name or address this installer takes is spelled like one of its flags, and
// such a value is what the flag package produces when the operator left a value out.
func refuseMisreadCommandLine(fs *flag.FlagSet) error {
	var misread error
	fs.Visit(func(f *flag.Flag) {
		if misread != nil {
			return
		}
		getter, ok := f.Value.(flag.Getter)
		if !ok {
			return
		}
		value, isString := getter.Get().(string)
		if !isString {
			return
		}
		if typed, isFlag := spellsAFlagOf(fs, value); isFlag {
			misread = fmt.Errorf("-%s took %q as its value, but %s is one of this installer's flags: "+
				"-%s probably needs a value of its own", f.Name, typed, typed, f.Name)
		}
	})
	if misread != nil {
		return misread
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q: this installer takes no positional arguments, and flags "+
			"after it would be ignored; put every flag before it or remove it", fs.Arg(0))
	}
	return nil
}

// spellsAFlagOf reports whether value is written as one of fs's flags ("-name", "--name" or either with
// "=..."), and returns it as typed up to any "=" so that whatever follows (which may be a secret) is not
// repeated. -h and -help count: the flag package answers to them without defining them.
func spellsAFlagOf(fs *flag.FlagSet, value string) (string, bool) {
	if !strings.HasPrefix(value, "-") {
		return "", false
	}
	typed, _, _ := strings.Cut(value, "=")
	name := strings.TrimPrefix(strings.TrimPrefix(typed, "-"), "-")
	if name == "" {
		return "", false
	}
	if name == "h" || name == "help" || fs.Lookup(name) != nil {
		return typed, true
	}
	return "", false
}

package svcconfig

import (
	"fmt"
	"strings"
)

// FlagValue returns the value one flag carries in a service's argument list, in the forms Go's flag package
// accepts: `--name value`, `--name=value`, and the same with a single dash.
//
// present=false means the flag is not there. More than one occurrence, or the flag as the last argument with no
// value, is an error: which value the service uses would then depend on parsing details nobody should have to
// reason about on a path that decides what runs as SYSTEM.
func FlagValue(args []string, name string) (value string, present bool, err error) {
	name = strings.TrimLeft(name, "-")
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		body := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		var v string
		switch {
		case body == name:
			if i+1 >= len(args) {
				return "", false, fmt.Errorf("--%s is the last argument and carries no value", name)
			}
			v = args[i+1]
			i++
		case strings.HasPrefix(body, name+"="):
			v = body[len(name)+1:]
		default:
			continue
		}
		if present {
			return "", false, fmt.Errorf("--%s appears more than once", name)
		}
		value, present = v, true
	}
	return value, present, nil
}

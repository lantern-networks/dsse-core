package dnsech

import (
	"errors"
	"fmt"

	"golang.org/x/net/dns/dnsmessage"
)

// echConfigVersion is the ECHConfig version of RFC 9849; a client ignores any other.
const echConfigVersion = 0xfe0d

// PublicNames returns the public names of the ECH configurations in the HTTPS records of a DNS response: the server
// names a client that uses them shows in place of the site it goes to. A response that sends the client on to another
// name, or cannot be read, is an error: what that client would use is then not known from here.
func PublicNames(raw []byte) ([]string, error) {
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		return nil, err
	}
	if m.Truncated {
		return nil, errors.New("dns answer truncated")
	}
	if m.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("dns answer: %v", m.RCode)
	}
	var names []string
	for _, rr := range m.Answers {
		body, ok := rr.Body.(*dnsmessage.HTTPSResource)
		if !ok {
			continue
		}
		if body.Priority == 0 {
			return nil, errors.New("https record in alias mode")
		}
		list, ok := body.GetParam(dnsmessage.SVCParamECH)
		if !ok {
			continue
		}
		found, err := configPublicNames(list)
		if err != nil {
			return nil, err
		}
		names = append(names, found...)
	}
	return names, nil
}

var errECHConfig = errors.New("malformed ech configuration")

// take cuts a vector with a length prefix of size bytes off the front of b.
func take(b []byte, size int) (vector, rest []byte, err error) {
	if len(b) < size {
		return nil, nil, errECHConfig
	}
	n := 0
	for _, c := range b[:size] {
		n = n<<8 | int(c)
	}
	if b = b[size:]; len(b) < n {
		return nil, nil, errECHConfig
	}
	return b[:n], b[n:], nil
}

func configPublicNames(list []byte) ([]string, error) {
	configs, rest, err := take(list, 2)
	if err != nil || len(rest) > 0 {
		return nil, errECHConfig
	}
	var names []string
	for len(configs) > 0 {
		if len(configs) < 2 {
			return nil, errECHConfig
		}
		version := int(configs[0])<<8 | int(configs[1])
		var body []byte
		if body, configs, err = take(configs[2:], 2); err != nil {
			return nil, err
		}
		if version != echConfigVersion {
			continue
		}
		if len(body) < 3 { // config_id, kem_id
			return nil, errECHConfig
		}
		if _, body, err = take(body[3:], 2); err != nil { // public_key
			return nil, err
		}
		if _, body, err = take(body, 2); err != nil { // cipher_suites
			return nil, err
		}
		if len(body) < 1 { // maximum_name_length
			return nil, errECHConfig
		}
		name, _, err := take(body[1:], 1)
		if err != nil || len(name) == 0 {
			return nil, errECHConfig
		}
		names = append(names, string(name))
	}
	return names, nil
}

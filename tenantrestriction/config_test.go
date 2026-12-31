package tenantrestriction

import "testing"

// ChatGPT takes several workspace IDs, separated by commas with no space, and answers every request that carries a
// malformed list with an error. IDs are case-sensitive here: they are sent as they were given.
func TestChatGPTTakesSeveralWorkspaces(t *testing.T) {
	const a, b = "0b7e4c5a-1111-4222-8333-444455556666", "Wsp_Two"
	for _, c := range []struct{ in, want string }{
		{a, a},
		{a + ", " + b, a + "," + b},
		{b + "," + b + " ," + a, b + "," + a},
		{a + ",,", ""},
		{a + ",not an id", ""},
		{a + "\r\nx: y", ""},
	} {
		got, err := Validate("openai_chatgpt", Setting{AllowedValue: c.in, Enabled: true})
		if (err != nil) != (c.want == "") || err == nil && got.AllowedValue != c.want {
			t.Errorf("%q: got %q, %v", c.in, got.AllowedValue, err)
		}
	}
}

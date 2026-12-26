package dlp

import "testing"

func TestATimeInMillisecondsIsNotACorporateNumber(t *testing.T) {
	found := func(s string) bool {
		for _, f := range Detect([]byte(s), "text/plain") {
			if f.Type == CorporateNumber {
				return true
			}
		}
		return false
	}
	if found(`{"ts":1798247000006}`) {
		t.Error("a time was taken for a corporate number")
	}
	for _, number := range []string{"7000012050002", "8700110005901", "9234567890123"} {
		if !found("no. " + number) {
			t.Errorf("%s was not found", number)
		}
	}
}

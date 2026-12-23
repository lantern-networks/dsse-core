package hotstore

import (
	"strings"
	"testing"
)

// 0.5.3: the access log's User column shows a person's name, and its User box searched only the OS account, so the
// name on the screen found none of that person's records.
func TestTheUserBoxFindsThePersonTheColumnShows(t *testing.T) {
	row := map[string]any{"user_id": `PC-1\taro`, "subject_user_id": "92224df2", "metadata": map[string]any{"person_source": "keycloak"}}
	for value, want := range map[string]bool{
		"TARO": true, "92224": true, "nobody": false, "": false,
		"Hanako\nkeycloak\t92224df2": true,
		"Hanako\nother\t92224df2":    false, // the same subject of another source is another person
		"Hanako\nkeycloak\t9222":     false,
		"Hanako\n92224df2":           false,
	} {
		if got := rowMatches(row, map[string]string{PersonFilter: value}, ""); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
	if rowMatches(map[string]any{"subject_user_id": "s"}, map[string]string{PersonFilter: "x\nkeycloak\ts"}, "") {
		t.Error("a record without a source matched a person of one")
	}

	where, args, err := buildPostgresSearchConditions(SearchQuery{TenantID: "t", Stream: "access",
		Filters: map[string]string{"decision": "deny", PersonFilter: "a%\nkeycloak\ts1\nokta\ts2", "session_id": "z"}})
	if err != nil {
		t.Fatal(err)
	}
	want := `(payload ->> 'user_id' ILIKE $5 OR payload ->> 'subject_user_id' ILIKE $5 OR ` +
		`(payload ->> 'subject_user_id' = $6 AND payload #>> '{metadata,person_source}' = $7) OR ` +
		`(payload ->> 'subject_user_id' = $8 AND payload #>> '{metadata,person_source}' = $9)) AND payload ->> $10 = $11`
	if !strings.Contains(where, want) || len(args) != 11 || args[4] != `%a\%%` || args[5] != "s1" || args[8] != "okta" {
		t.Errorf("%s\n%q", where, args)
	}

	clause, params := (&ClickHouseStore{}).buildWhere(SearchQuery{TenantID: "t", Filters: map[string]string{PersonFilter: "a\nkeycloak\ts1"}})
	if !strings.Contains(clause, "JSONExtractString(raw, 'metadata', 'person_source') = {person_source0:String}") ||
		params["person_text"] != "a" || params["person_subject0"] != "s1" || params["person_source0"] != "keycloak" || strings.Contains(clause, "s1") {
		t.Errorf("%s %v", clause, params)
	}
}

func TestAPersonFilterThatNamesTooManyIsRefused(t *testing.T) {
	value := "kim" + strings.Repeat("\nokta\ts", maxFilterPeople)
	if err := CheckPersonFilter(value); err != nil {
		t.Fatal(err)
	}
	if CheckPersonFilter(value+"\nokta\tone-more") == nil {
		t.Fatal("people were left out of a search without a word")
	}
}

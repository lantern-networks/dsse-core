package hotstore

import (
	"fmt"
	"strings"
)

// PersonFilter is the search filter behind the Logs screen's User box. The screen shows a person by the name the
// People directory has, the record holds the subject and the source, and a record with neither holds the OS
// account: what is typed is looked for in the account and the subject, and the people whose name it matches are
// given beside it, each with their source (a subject alone is not one person).
const PersonFilter = "person"

// maxFilterPeople bounds the people one search names. A search that names more is refused (CheckPersonFilter), not
// cut short: a search that left people out would read as one that found nothing of theirs.
const maxFilterPeople = 50

// CheckPersonFilter refuses a filter that names more people than one search can look for.
func CheckPersonFilter(value string) error {
	if named := strings.Count(strings.TrimRight(value, "\n"), "\n"); named > maxFilterPeople {
		return fmt.Errorf("the person filter names %d people; one search names at most %d", named, maxFilterPeople)
	}
	return nil
}

type filterPerson struct{ Source, Subject string }

// parsePersonFilter reads the filter's value: the text on the first line, then one person a line, source and
// subject separated by a tab. A line that is not that names nobody.
func parsePersonFilter(value string) (string, []filterPerson) {
	lines := strings.Split(value, "\n")
	var people []filterPerson
	for _, line := range lines[1:] {
		source, subject, ok := strings.Cut(line, "\t")
		if ok && source != "" && subject != "" && len(people) < maxFilterPeople {
			people = append(people, filterPerson{Source: source, Subject: subject})
		}
	}
	return strings.TrimSpace(lines[0]), people
}

func rowMatchesPerson(row map[string]any, value string) bool {
	text, people := parsePersonFilter(value)
	subject := stringValue(row["subject_user_id"])
	for _, held := range []string{stringValue(row["user_id"]), subject} {
		if text != "" && strings.Contains(strings.ToLower(held), strings.ToLower(text)) {
			return true
		}
	}
	metadata, _ := row["metadata"].(map[string]any)
	source := stringValue(metadata["person_source"])
	for _, p := range people {
		if p.Subject == subject && p.Source == source {
			return true
		}
	}
	return false
}

// postgresPersonCondition is the same question in SQL, its arguments numbered from next.
func postgresPersonCondition(value string, next int) (string, []any) {
	text, people := parsePersonFilter(value)
	var either []string
	var args []any
	if text != "" {
		either = append(either, fmt.Sprintf("payload ->> 'user_id' ILIKE $%d OR payload ->> 'subject_user_id' ILIKE $%d", next, next))
		args = append(args, "%"+likeEscape(text)+"%")
		next++
	}
	for _, p := range people {
		either = append(either, fmt.Sprintf("(payload ->> 'subject_user_id' = $%d AND payload #>> '{metadata,person_source}' = $%d)", next, next+1))
		args = append(args, p.Subject, p.Source)
		next += 2
	}
	if len(either) == 0 {
		return "FALSE", nil
	}
	return "(" + strings.Join(either, " OR ") + ")", args
}

// clickHousePersonCondition is the same question for ClickHouse, its parameters added to params.
func clickHousePersonCondition(value string, params map[string]string) string {
	text, people := parsePersonFilter(value)
	var either []string
	if text != "" {
		params["person_text"] = text
		for _, field := range []string{"user_id", "subject_user_id"} {
			either = append(either, "positionCaseInsensitiveUTF8(JSONExtractString(raw, '"+field+"'), {person_text:String}) > 0")
		}
	}
	for i, p := range people {
		subject, source := fmt.Sprintf("person_subject%d", i), fmt.Sprintf("person_source%d", i)
		params[subject], params[source] = p.Subject, p.Source
		either = append(either, fmt.Sprintf("(JSONExtractString(raw, 'subject_user_id') = {%s:String} AND JSONExtractString(raw, 'metadata', 'person_source') = {%s:String})", subject, source))
	}
	if len(either) == 0 {
		return "0"
	}
	return "(" + strings.Join(either, " OR ") + ")"
}

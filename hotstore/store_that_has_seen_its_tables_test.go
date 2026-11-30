package hotstore

// storeThatHasSeenItsTables is a store past its first look at its tables, for tests whose server is a stand-in or
// whose table is made without the rollup: a store inserts only once it has seen an events table with its view
// (clickhouse.go, insertHold), and these tests are about something else.
func storeThatHasSeenItsTables(s *ClickHouseStore) *ClickHouseStore {
	s.markComplete(true)
	return s
}

package main

import (
	"sort"
	"strconv"
)

// sortVersionsDesc sorts version strings newest first.
func sortVersionsDesc(s []string) {
	sort.SliceStable(s, func(i, j int) bool {
		if c := cmpKeys(vkey(s[i]), vkey(s[j])); c != 0 {
			return c > 0
		}
		return s[i] > s[j]
	})
}

// Paging limits for the list endpoints.
const (
	defaultPageRows = 50
	maxPageRows     = 500
)

// pageOf returns the window of rows that the offset and limit in q ask for, with the offset
// and limit it used. A missing limit becomes defaultPageRows; a larger one is cut to maxPageRows.
func pageOf[T any](rows []T, q map[string]string) (page []T, offset, limit int) {
	offset, _ = strconv.Atoi(q["offset"])
	limit, _ = strconv.Atoi(q["limit"])
	if limit <= 0 {
		limit = defaultPageRows
	}
	limit = min(limit, maxPageRows)
	offset = min(max(offset, 0), len(rows))
	end := min(offset+limit, len(rows))
	return rows[offset:end:end], offset, limit
}

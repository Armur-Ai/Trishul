package history

import (
	"testing"
	"time"
)

func openTestDB(t *testing.T) *DB {
	t.Helper()
	// Open() derives its path from $HOME; point it at an isolated temp dir.
	t.Setenv("HOME", t.TempDir())
	db, err := Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestSaveListGet(t *testing.T) {
	db := openTestDB(t)

	rec := &ScanRecord{
		TaskID: "task-1", Target: "repo", Language: "go", ScanType: "simple",
		Status: "success", Critical: 1, High: 2, Results: `{}`,
		CreatedAt: time.Now(),
	}
	if err := db.Save(rec); err != nil {
		t.Fatalf("Save: %v", err)
	}

	list, err := db.List(10)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 record, got %d", len(list))
	}
	if list[0].TaskID != "task-1" || list[0].Critical != 1 || list[0].High != 2 {
		t.Errorf("listed record wrong: %+v", list[0])
	}

	got, err := db.Get("task-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Target != "repo" || got.Language != "go" {
		t.Errorf("got record wrong: %+v", got)
	}

	byID, err := db.GetByID(got.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if byID.TaskID != "task-1" {
		t.Errorf("GetByID returned %q", byID.TaskID)
	}
}

func TestSaveUpsertUpdatesExisting(t *testing.T) {
	db := openTestDB(t)
	now := time.Now()
	if err := db.Save(&ScanRecord{TaskID: "t", Target: "r", Status: "pending", CreatedAt: now}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := db.Save(&ScanRecord{TaskID: "t", Target: "r", Status: "success", Critical: 5, CreatedAt: now}); err != nil {
		t.Fatalf("Save (update): %v", err)
	}
	got, err := db.Get("t")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Status != "success" || got.Critical != 5 {
		t.Errorf("upsert did not update fields: %+v", got)
	}
	list, _ := db.List(10)
	if len(list) != 1 {
		t.Errorf("upsert should not create a second row, got %d", len(list))
	}
}

func TestListOrdersMostRecentFirst(t *testing.T) {
	db := openTestDB(t)
	base := time.Now()
	db.Save(&ScanRecord{TaskID: "old", Target: "r", CreatedAt: base.Add(-time.Hour)})
	db.Save(&ScanRecord{TaskID: "new", Target: "r", CreatedAt: base})

	list, err := db.List(10)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 2 || list[0].TaskID != "new" {
		t.Errorf("expected most-recent-first ordering, got %+v", list)
	}
}

func TestClear(t *testing.T) {
	db := openTestDB(t)
	db.Save(&ScanRecord{TaskID: "t", Target: "r", CreatedAt: time.Now()})
	if err := db.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	list, _ := db.List(10)
	if len(list) != 0 {
		t.Errorf("expected empty history after Clear, got %d", len(list))
	}
}

func TestGetMissingReturnsError(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Get("absent"); err == nil {
		t.Error("expected error for missing task id")
	}
}

func TestCompare(t *testing.T) {
	db := openTestDB(t)
	now := time.Now()
	r1 := `{"security_issues":[{"path":"a.go","message":"sqli"},{"path":"b.go","message":"xss"}]}`
	r2 := `{"security_issues":[{"path":"b.go","message":"xss"},{"path":"c.go","message":"ssrf"}]}`
	db.Save(&ScanRecord{TaskID: "s1", Target: "r", Results: r1, CreatedAt: now})
	db.Save(&ScanRecord{TaskID: "s2", Target: "r", Results: r2, CreatedAt: now})

	newF, fixedF, err := db.Compare("s1", "s2")
	if err != nil {
		t.Fatalf("Compare: %v", err)
	}
	if len(newF) != 1 || newF[0] != "security_issues:c.go:ssrf" {
		t.Errorf("new findings = %v, want the ssrf in c.go", newF)
	}
	if len(fixedF) != 1 || fixedF[0] != "security_issues:a.go:sqli" {
		t.Errorf("fixed findings = %v, want the sqli in a.go", fixedF)
	}
}

func TestCompareMissingScan(t *testing.T) {
	db := openTestDB(t)
	if _, _, err := db.Compare("nope1", "nope2"); err == nil {
		t.Error("expected error comparing missing scans")
	}
}

func TestExtractFindingKeys(t *testing.T) {
	keys := extractFindingKeys(`{"security_issues":[{"path":"a.go","message":"m"}],"ignored":"not-a-slice"}`)
	if len(keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(keys))
	}
	if !keys["security_issues:a.go:m"] {
		t.Errorf("expected composed key, got %v", keys)
	}
}

func TestExtractFindingKeysMalformed(t *testing.T) {
	if keys := extractFindingKeys("not json"); len(keys) != 0 {
		t.Errorf("malformed JSON should yield no keys, got %v", keys)
	}
}

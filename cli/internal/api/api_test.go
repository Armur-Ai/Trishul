package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewClientAndWithAPIKey(t *testing.T) {
	c := NewClient("http://x")
	if c.BaseURL != "http://x" {
		t.Errorf("BaseURL = %q", c.BaseURL)
	}
	if c.HTTPClient == nil {
		t.Fatal("HTTPClient should be initialized")
	}
	if c.WithAPIKey("k").APIKey != "k" {
		t.Error("WithAPIKey did not set key")
	}
}

func TestScanRepositorySimpleEndpointAndAuth(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&gotBody)
		json.NewEncoder(w).Encode(map[string]string{"task_id": "T123"})
	}))
	defer srv.Close()

	c := NewClient(srv.URL).WithAPIKey("secret")
	id, err := c.ScanRepository("https://github.com/x/y", "go", false)
	if err != nil {
		t.Fatalf("ScanRepository: %v", err)
	}
	if id != "T123" {
		t.Errorf("task id = %q, want T123", id)
	}
	if gotPath != "/api/v1/scan/repo" {
		t.Errorf("path = %q, want simple scan endpoint", gotPath)
	}
	if gotAuth != "Bearer secret" {
		t.Errorf("auth header = %q, want Bearer secret", gotAuth)
	}
	if gotBody["repository_url"] != "https://github.com/x/y" || gotBody["language"] != "go" {
		t.Errorf("request body wrong: %v", gotBody)
	}
}

func TestScanRepositoryAdvancedEndpoint(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		json.NewEncoder(w).Encode(map[string]string{"task_id": "T"})
	}))
	defer srv.Close()

	if _, err := NewClient(srv.URL).ScanRepository("u", "go", true); err != nil {
		t.Fatalf("ScanRepository: %v", err)
	}
	if gotPath != "/api/v1/advanced-scan/repo" {
		t.Errorf("path = %q, want advanced scan endpoint", gotPath)
	}
}

func TestScanRepositoryNoAuthHeaderWhenNoKey(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		json.NewEncoder(w).Encode(map[string]string{"task_id": "T"})
	}))
	defer srv.Close()

	NewClient(srv.URL).ScanRepository("u", "go", false)
	if gotAuth != "" {
		t.Errorf("no API key set, but Authorization header was %q", gotAuth)
	}
}

func TestScanRepositoryNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := NewClient(srv.URL).ScanRepository("u", "go", false); err == nil {
		t.Error("expected error on non-200 status")
	}
}

func TestScanRepositoryMissingTaskID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"other": "value"})
	}))
	defer srv.Close()
	if _, err := NewClient(srv.URL).ScanRepository("u", "go", false); err == nil {
		t.Error("expected error when task_id absent")
	}
}

func TestGetTaskStatusSuccessWithData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/status/T1" {
			t.Errorf("unexpected status path %q", r.URL.Path)
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "success",
			"data":   map[string]interface{}{"findings": []interface{}{}},
		})
	}))
	defer srv.Close()

	status, data, err := NewClient(srv.URL).GetTaskStatus("T1")
	if err != nil {
		t.Fatalf("GetTaskStatus: %v", err)
	}
	if status != "success" {
		t.Errorf("status = %q, want success", status)
	}
	if data == nil {
		t.Error("expected data map for success status")
	}
}

func TestGetTaskStatusPendingHasNoData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"status": "pending"})
	}))
	defer srv.Close()

	status, data, err := NewClient(srv.URL).GetTaskStatus("T1")
	if err != nil {
		t.Fatalf("GetTaskStatus: %v", err)
	}
	if status != "pending" || data != nil {
		t.Errorf("pending status should have nil data, got status=%q data=%v", status, data)
	}
}

func TestGetTaskStatusMissingStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]interface{}{"foo": "bar"})
	}))
	defer srv.Close()
	if _, _, err := NewClient(srv.URL).GetTaskStatus("T1"); err == nil {
		t.Error("expected error when status field absent")
	}
}

func TestBaseURLTrailingSlashTrimmed(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		json.NewEncoder(w).Encode(map[string]string{"task_id": "T"})
	}))
	defer srv.Close()

	// Add a trailing slash to the base URL; the path must not double up.
	NewClient(srv.URL+"/").ScanRepository("u", "go", false)
	if gotPath != "/api/v1/scan/repo" {
		t.Errorf("path = %q, trailing slash not trimmed", gotPath)
	}
}

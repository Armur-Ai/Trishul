package intel

import "testing"

const sampleKEV = `{"vulnerabilities":[
	{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2",
	 "vulnerabilityName":"Apache Log4j2 RCE","dateAdded":"2021-12-10",
	 "shortDescription":"Log4Shell","dueDate":"2021-12-24",
	 "knownRansomwareCampaignUse":"Known"},
	{"cveID":"CVE-2017-0144","vendorProject":"Microsoft","product":"SMBv1",
	 "vulnerabilityName":"EternalBlue","dateAdded":"2022-02-10",
	 "shortDescription":"SMB RCE","dueDate":"2022-02-24",
	 "knownRansomwareCampaignUse":"Known"}
]}`

func TestParseKEVCatalog(t *testing.T) {
	cache, err := parseKEVCatalog([]byte(sampleKEV))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cache) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(cache))
	}
	entry, ok := cache["CVE-2021-44228"]
	if !ok {
		t.Fatal("missing Log4Shell entry")
	}
	if entry.Product != "Log4j2" {
		t.Errorf("product = %q, want Log4j2", entry.Product)
	}
	if entry.DueDate != "2021-12-24" {
		t.Errorf("due date = %q, want 2021-12-24", entry.DueDate)
	}
	if entry.RansomwareUse != "Known" {
		t.Errorf("ransomware use = %q, want Known", entry.RansomwareUse)
	}
}

func TestParseKEVCatalogInvalid(t *testing.T) {
	if _, err := parseKEVCatalog([]byte("{bad")); err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestParseKEVCatalogEmpty(t *testing.T) {
	cache, err := parseKEVCatalog([]byte(`{"vulnerabilities":[]}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cache) != 0 {
		t.Errorf("expected empty cache, got %d entries", len(cache))
	}
}

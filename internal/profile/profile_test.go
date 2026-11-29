package profile

import (
	"testing"

	"ircollect/internal/model"
)

func TestEmbeddedProfilesLoad(t *testing.T) {
	ps, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) < 16 {
		t.Fatalf("only %d profiles", len(ps))
	}
}

// itemsFor lists the item IDs of a category that apply to a fingerprint.
func itemsFor(t *testing.T, f *model.Fingerprint, cat string) map[string]bool {
	ps, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, s := range Applicable(ps, f, model.KindHost, nil) {
		if s.Category.ID != cat {
			continue
		}
		for _, it := range s.Category.Items {
			if TagsOK(it.RequiresTags, f) {
				out[it.ID] = true
			}
		}
	}
	return out
}

func TestOldWindowsGetsLegacyItems(t *testing.T) {
	win7 := &model.Fingerprint{Platform: "windows"}
	for _, tg := range []string{"windows", "windows-legacy", "ps-legacy", "ps2"} {
		win7.AddTag(tg)
	}
	modern := &model.Fingerprint{Platform: "windows"}
	modern.AddTag("windows")

	old := itemsFor(t, win7, "volatile")
	if old["processes"] || !old["processes_wmi"] || old["tcp"] || !old["netstat_legacy"] || old["process_hashes"] || !old["process_hashes_legacy"] {
		t.Fatalf("Windows 7 volatile items: %v", old)
	}
	now := itemsFor(t, modern, "volatile")
	if !now["processes"] || now["processes_wmi"] || !now["tcp"] || now["process_hashes_legacy"] {
		t.Fatalf("modern volatile items: %v", now)
	}
	if acc := itemsFor(t, win7, "accounts"); acc["local_users"] || !acc["local_users_legacy"] {
		t.Fatalf("Windows 7 accounts: %v", acc)
	}
	if n := itemsFor(t, modern, "ntfs_metadata"); !n["mft"] || !n["usnjrnl"] {
		t.Fatalf("ntfs_metadata: %v", n)
	}
}

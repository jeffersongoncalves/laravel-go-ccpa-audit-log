package ccpaauditlog_test

import (
	"slices"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	"github.com/jeffersongoncalves/laravel-go-ccpa-audit-log"
	"github.com/jeffersongoncalves/laravel-go-privacy"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestLogsColumnNamesAndDetectsTampering(t *testing.T) {
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			privacy.New(func(cfg *privacy.Config) {
				cfg.Models = []privacy.Model{{Name: "Customer", Table: "customers", Fields: []privacy.Field{
					{Column: "name"}, {Column: "email", Anonymize: privacy.Hash},
				}}}
			}),
			ccpaauditlog.New(),
		},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	ann := privacy.NewSubject("Customer", 1)
	support := privacy.NewSubject("User", 7)

	viewed := must(ccpaauditlog.Viewed(ctx, ann, "Support ticket #42"))
	viewed.Actor = &support
	log := must(ccpaauditlog.Record(ctx, viewed))
	if log.Action != "viewed" || *log.Purpose != "Support ticket #42" || !slices.Equal(log.Columns.V, []string{"name", "email"}) {
		t.Errorf("log = %+v", log)
	}

	if _, ok, err := ccpaauditlog.Updated(ctx, ann, "updated_at"); ok || err != nil {
		t.Error("updated_at is not personal information")
	}
	entry, ok, err := ccpaauditlog.Updated(ctx, ann, "email", "updated_at")
	if !ok || err != nil || !slices.Equal(entry.Columns, []string{"email"}) {
		t.Fatalf("updated = %+v %v %v", entry, ok, err)
	}
	must(ccpaauditlog.Record(ctx, entry))
	must(ccpaauditlog.Record(ctx, ccpaauditlog.Deleted(ann)))
	if _, err := ccpaauditlog.Viewed(ctx, privacy.NewSubject("Order", 1), "x"); err == nil {
		t.Error("Order is not declared")
	}

	if n := must(model.Query[privacy.AuditLog]().Count(ctx)); n != 3 {
		t.Errorf("entries = %d", n)
	}
	client.Command("ccpa:audit-verify").AssertSuccessful()

	if _, err := db.Table("privacy_audit_logs").Where("id", "=", 2).Update(ctx, db.Values{"action": "viewed"}); err != nil {
		t.Fatal(err)
	}
	if broken := must(ccpaauditlog.Verify(ctx)); broken != 2 {
		t.Errorf("broken = %d", broken)
	}
	client.Command("ccpa:audit-verify").AssertFailed()
}

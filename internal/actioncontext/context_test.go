package actioncontext

import (
	"strings"
	"testing"
)

func TestBuildContext_WireTransfer_RedactsIBAN(t *testing.T) {
	const rawIBAN = "GB29NWBK60161331926819"
	ctx := BuildContext("wire_transfer", map[string]interface{}{
		"amount":           5000.0,
		"currency":         "USD",
		"beneficiary_name": "Demo Vendor",
		"beneficiary_iban": rawIBAN,
		"reference":        "invoice 42",
	})
	if ctx == nil {
		t.Fatal("BuildContext returned nil for wire_transfer with fields")
	}
	if ctx.Action != "wire_transfer" {
		t.Errorf("Action = %q, want wire_transfer", ctx.Action)
	}

	// Non-sensitive fields pass through.
	if ctx.Fields["amount"] != 5000.0 {
		t.Errorf("amount = %v, want 5000", ctx.Fields["amount"])
	}
	if ctx.Fields["beneficiary_name"] != "Demo Vendor" {
		t.Errorf("beneficiary_name = %v", ctx.Fields["beneficiary_name"])
	}

	// IBAN must be redacted — the raw value must NEVER appear anywhere in the
	// built context. This is the core safety guarantee.
	ibanField, _ := ctx.Fields["beneficiary_iban"].(string)
	if ibanField == "" {
		t.Fatal("beneficiary_iban missing from context")
	}
	if strings.Contains(ibanField, rawIBAN) {
		t.Errorf("raw IBAN leaked in field: %q", ibanField)
	}
	if !strings.Contains(ibanField, "IBAN") {
		t.Errorf("redacted IBAN should be self-labelling, got %q", ibanField)
	}
	// Belt-and-suspenders: scan the entire context for the raw secret.
	for k, v := range ctx.Fields {
		if s, ok := v.(string); ok && strings.Contains(s, rawIBAN) {
			t.Errorf("raw IBAN leaked in field %q: %q", k, s)
		}
	}
}

func TestBuildContext_ExecuteQuery_TruncatesSQL(t *testing.T) {
	longSQL := "SELECT * FROM t WHERE x = '" + strings.Repeat("a", 600) + "'"
	ctx := BuildContext("execute_query", map[string]interface{}{
		"database":  "analytics",
		"sql":       longSQL,
		"row_limit": 100,
	})
	if ctx == nil {
		t.Fatal("nil context for execute_query")
	}
	sql, _ := ctx.Fields["sql"].(string)
	if len([]rune(sql)) > 500+len([]rune("… (truncated)")) {
		t.Errorf("SQL not truncated: len=%d", len([]rune(sql)))
	}
	if !strings.HasSuffix(sql, "(truncated)") {
		t.Errorf("expected truncation marker, got tail %q", sql[len(sql)-20:])
	}
	if ctx.Fields["database"] != "analytics" {
		t.Errorf("database = %v", ctx.Fields["database"])
	}
}

func TestBuildContext_SendEmail_RedactsRecipient(t *testing.T) {
	const rawTo = "ceo@acme-corp.example.com"
	ctx := BuildContext("send_email", map[string]interface{}{
		"to":      rawTo,
		"subject": "Q3 numbers",
	})
	if ctx == nil {
		t.Fatal("nil context for send_email")
	}
	to, _ := ctx.Fields["to"].(string)
	if strings.Contains(to, rawTo) {
		t.Errorf("raw recipient leaked: %q", to)
	}
	if ctx.Fields["subject"] != "Q3 numbers" {
		t.Errorf("subject = %v", ctx.Fields["subject"])
	}
}

func TestBuildContext_UnknownAction_Nil(t *testing.T) {
	if ctx := BuildContext("frobnicate", map[string]interface{}{"x": 1}); ctx != nil {
		t.Errorf("unknown action should yield nil, got %+v", ctx)
	}
}

func TestBuildContext_KnownActionNoFields_Nil(t *testing.T) {
	// Registered action but none of its params present → nil (nothing to store).
	if ctx := BuildContext("wire_transfer", map[string]interface{}{"unrelated": 1}); ctx != nil {
		t.Errorf("no recognised fields should yield nil, got %+v", ctx)
	}
	if ctx := BuildContext("wire_transfer", nil); ctx != nil {
		t.Errorf("nil params should yield nil, got %+v", ctx)
	}
}

func TestBuildContext_OmitsAbsentFields(t *testing.T) {
	ctx := BuildContext("wire_transfer", map[string]interface{}{"amount": 10.0})
	if ctx == nil {
		t.Fatal("nil context")
	}
	if _, present := ctx.Fields["beneficiary_iban"]; present {
		t.Error("absent field should not appear in context")
	}
	if len(ctx.Fields) != 1 {
		t.Errorf("expected 1 field, got %d (%+v)", len(ctx.Fields), ctx.Fields)
	}
}

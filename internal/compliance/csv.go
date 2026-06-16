package compliance

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
)

// csvColumns is the fixed, documented column order for the general-format CSV
// export. It is the flattened ReportEvent. The order is stable — auditors and
// downstream spreadsheets bind to it — so append new columns at the END only;
// never reorder or remove.
var csvColumns = []string{
	"timestamp",
	"event",
	"agent_id",
	"action",
	"control_id",
	"control_name",
	"layer",
	"verdict",
	"matched_field",
	"matched_hint",
	"summary",
	"remediation",
	"owasp",
	"eu_ai_act",
	"decision_source",
	"approver",
	"legacy",
	"note",
	"result",
}

// ToCSV serializes a report's events as RFC 4180 CSV: a header row followed by
// one row per event, in the report's (chronological) order.
//
// When the report carries an Attestation, a leading metadata/attestation block
// is emitted as `#`-prefixed comment lines ABOVE the table — so the CSV is
// self-describing and carries the tamper-evidence proof inline. Readers that
// want only the table set csv.Reader.Comment = '#' to skip them. When there is
// no attestation (e.g. a renderer used directly), no comment block is written
// and the output is just the table.
func ToCSV(rep Report) ([]byte, error) {
	var buf bytes.Buffer

	if rep.Attestation != nil {
		writeCSVCommentBlock(&buf, rep)
	}

	w := csv.NewWriter(&buf)
	if err := w.Write(csvColumns); err != nil {
		return nil, err
	}
	for _, e := range rep.Events {
		row := []string{
			e.Timestamp,
			e.Event,
			e.AgentID,
			e.Action,
			e.ControlID,
			e.ControlName,
			e.Layer,
			e.Verdict,
			e.MatchedField,
			e.MatchedHint,
			e.Summary,
			e.Remediation,
			e.OWASP,
			e.EUAIAct,
			e.DecisionSource,
			e.Approver,
			strconv.FormatBool(e.Legacy),
			e.Note,
			e.Result,
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ToRegulatoryCSV serializes a framework-shaped regulatory report as RFC-4180
// CSV: a `#`-prefixed self-describing header (framework, citations, disclaimer,
// window, attestation) above a table whose columns are the framework's own
// column set, in order. Mirrors ToCSV's comment-block convention so the same
// downstream readers (csv.Reader.Comment='#') work for both.
func ToRegulatoryCSV(rep RegulatoryReport) ([]byte, error) {
	var buf bytes.Buffer

	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&buf, "# %s: %s\n", k, v)
		}
	}
	buf.WriteString("# Kernel Regulatory Export\n")
	line("framework", rep.Framework)
	line("framework_name", rep.FrameworkName)
	for _, c := range rep.Citations {
		line("citation", c)
	}
	line("disclaimer", rep.Disclaimer)
	line("customer_id", rep.CustomerID)
	line("generated_at", rep.GeneratedAt)
	line("window_from", rep.From)
	line("window_to", rep.To)
	line("event_count", strconv.Itoa(rep.EventCount))
	if a := rep.Attestation; a != nil {
		line("attestation.chain_intact", strconv.FormatBool(a.ChainIntact))
		if !a.ChainIntact {
			line("attestation.first_bad_seq", strconv.FormatInt(a.FirstBadSeq, 10))
		}
		line("attestation.rows_verified", strconv.Itoa(a.RowsVerified))
		line("attestation.signing_key_fingerprint", a.SigningKeyFingerprint)
		line("attestation.verified_at", a.VerifiedAt)
	}

	w := csv.NewWriter(&buf)
	if err := w.Write(rep.Columns); err != nil {
		return nil, err
	}
	for _, ev := range rep.Events {
		row := make([]string, len(rep.Columns))
		for i, c := range rep.Columns {
			row[i] = ev[c]
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeCSVCommentBlock emits the leading `#`-prefixed metadata + attestation
// lines for a report. Kept above the csv.Writer so the table itself stays
// clean RFC-4180. Order is stable for downstream parsers that key on it.
func writeCSVCommentBlock(buf *bytes.Buffer, rep Report) {
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(buf, "# %s: %s\n", k, v)
		}
	}
	buf.WriteString("# Kernel Compliance Report\n")
	line("scope", rep.Scope)
	line("id", rep.ID)
	line("agent_id", rep.AgentID)
	line("date", rep.Date)
	line("customer_id", rep.CustomerID)
	line("format", rep.Format)
	line("generated_at", rep.GeneratedAt)
	line("event_count", strconv.Itoa(rep.EventCount))

	a := rep.Attestation
	line("attestation.chain_intact", strconv.FormatBool(a.ChainIntact))
	if !a.ChainIntact {
		line("attestation.first_bad_seq", strconv.FormatInt(a.FirstBadSeq, 10))
	}
	line("attestation.rows_verified", strconv.Itoa(a.RowsVerified))
	line("attestation.signing_key_fingerprint", a.SigningKeyFingerprint)
	line("attestation.verified_at", a.VerifiedAt)
}

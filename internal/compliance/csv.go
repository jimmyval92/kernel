package compliance

import (
	"bytes"
	"encoding/csv"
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
// one row per event, in the report's (chronological) order. The CSV carries
// the event table only; report-level metadata (scope, id/agent/date,
// generated_at, customer) travels in the JSON format and the HTTP response
// headers. Columns follow csvColumns exactly.
func ToCSV(rep Report) ([]byte, error) {
	var buf bytes.Buffer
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

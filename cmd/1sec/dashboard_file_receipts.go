package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A display projection of the existing activity response. Only the most
// recent observation per returned path is supplied. Receipt order cannot
// establish event order, parentage, file presence or any response outcome.
type recentFileReceipt struct {
	Source        string          `json:"source"`
	Change        string          `json:"latest_change"`
	Sequence      uint64          `json:"sequence"`
	Receipt       json.RawMessage `json:"last_receipt"`
	Observations  *uint64         `json:"observations"`
	Attributed    *uint64         `json:"with_process"`
	WriterChanges json.RawMessage `json:"writer_changes"`
	Returns       *uint64         `json:"reappearances"`
	Comparison    string          `json:"last_comparison"`
	Uncertain     *bool           `json:"order_or_loss_unknown"`
	AlertID       string          `json:"latest_alert_id"`
	at            time.Time
}

func receiptLabel(v string, allowed ...string) string {
	for _, a := range allowed {
		if a == v {
			return a
		}
	}
	return "unknown"
}

func fileReceiptNumber(n, max *uint64) string {
	if n == nil || max == nil || *n > *max {
		return "unknown"
	}
	return strconv.FormatUint(*n, 10)
}

func (r recentFileReceipt) print(w *strings.Builder, seen *uint64) {
	w.WriteString("  #")
	w.WriteString(strconv.FormatUint(r.Sequence, 10))
	w.WriteString("  ")
	if r.at.IsZero() {
		w.WriteString("receipt unknown")
	} else {
		var stamp [len(time.RFC3339Nano)]byte
		w.Write(r.at.AppendFormat(stamp[:0], time.RFC3339Nano))
	}
	w.WriteByte('\n')
	source := receiptLabel(r.Source, "reported", "polling", "realtime")
	change := receiptLabel(r.Change, "created", "modified", "deleted", "close_write", "moved_to", "moved_from", "execution reported")
	w.WriteString("    " + source + " / " + change + "\n")
	n := r.Observations
	if n != nil && (*n == 0 || seen != nil && *n > *seen) {
		n = nil
	}
	process := "process count unknown"
	if n != nil && r.Attributed != nil && *r.Attributed <= *n {
		process = strconv.FormatUint(*r.Attributed, 10) + "/" + strconv.FormatUint(*n, 10) + " with process"
	}
	var changes *uint64
	if v, err := strconv.ParseUint(string(r.WriterChanges), 10, 64); err == nil && n != nil && v < *n && (v == 0 || r.Attributed != nil && *r.Attributed <= *n && v < *r.Attributed) {
		changes = &v
	}
	comparison := receiptLabel(r.Comparison, "same", "different", "none", "unknown")
	w.WriteString("    " + process + " / writer changes " + fileReceiptNumber(changes, n) + "\n")
	// A return requires an observed removal and a later creation.
	if n != nil && r.Returns != nil && *r.Returns > *n/2 {
		r.Returns = nil
	}
	w.WriteString("    returns " + fileReceiptNumber(r.Returns, n) + " / digest " + comparison + "\n")
	if r.Uncertain == nil {
		fmt.Fprintln(w, "    order and loss unknown")
	} else if *r.Uncertain {
		fmt.Fprintln(w, "    order or loss uncertain")
	}
	if id := monitorFit(r.AlertID, 40); id != "" {
		w.WriteString("    Linked alert " + id + "\n")
	}
}

// Keep the panel to one write, including the empty and incomplete cases.
func renderFileReceipts(w io.Writer, data json.RawMessage) {
	var panel strings.Builder
	appendFileReceipts(&panel, data)
	_, _ = io.WriteString(w, panel.String())
}

// A seventeenth element signals an oversized list. Older reports may omit
// the entire list. In that case leave the details unavailable.
type receiptList [17]json.RawMessage

type receiptPanel struct {
	Seen         *uint64      `json:"observations"`
	WithProcess  *uint64      `json:"with_process"`
	Paths        *uint64      `json:"paths"`
	Uncertain    *uint64      `json:"uncertain_paths"`
	Reappeared   *uint64      `json:"reappearances"`
	Unidentified *uint64      `json:"without_path"`
	Recent       *receiptList `json:"recent"`
}

// Returned paths can be a subset. Compare only lower bounds, subtracting
// known counts to avoid overflow. Never replace missing data with zero.
func (f receiptPanel) agrees(returned int, rows []recentFileReceipt) bool {
	if returned < 0 {
		return false
	}
	if f.Seen == nil || f.WithProcess == nil || f.Paths == nil || f.Uncertain == nil ||
		f.Reappeared == nil || f.Unidentified == nil || *f.WithProcess > *f.Seen ||
		*f.Uncertain > *f.Paths || *f.Paths > *f.Seen || *f.Reappeared > *f.Seen/2 ||
		uint64(returned) > *f.Paths || (*f.Paths == 0 && *f.Seen != 0) {
		return false
	}
	seen, attributed, returns, uncertain := *f.Seen, *f.WithProcess, *f.Reappeared, *f.Uncertain
	for _, r := range rows {
		if r.Uncertain != nil && *r.Uncertain {
			if uncertain == 0 {
				return false
			}
			uncertain--
		}
		if r.Observations == nil || *r.Observations == 0 {
			continue
		}
		n := *r.Observations
		if n > seen {
			return false
		}
		seen -= n
		if r.Attributed != nil && *r.Attributed <= n {
			if *r.Attributed > attributed {
				return false
			}
			attributed -= *r.Attributed
		}
		if r.Returns != nil && *r.Returns <= n/2 {
			if *r.Returns > returns {
				return false
			}
			returns -= *r.Returns
		}
	}
	return true
}

func decodeReceipts(recent []json.RawMessage) []recentFileReceipt {
	rows := make([]recentFileReceipt, 0, len(recent))
	freq := make(map[uint64]int, len(recent))
	for _, raw := range recent {
		var r recentFileReceipt
		if json.Unmarshal(raw, &r) != nil {
			// Only malformed rows require a separate identity read. Their
			// references still count when deciding whether an ID is unique.
			var id struct {
				Sequence uint64 `json:"sequence"`
			}
			if json.Unmarshal(raw, &id) == nil && id.Sequence != 0 {
				freq[id.Sequence]++
			}
			continue
		}
		if r.Sequence == 0 {
			continue
		}
		freq[r.Sequence]++
		var t time.Time
		if t.UnmarshalJSON(r.Receipt) == nil && !t.IsZero() {
			r.at = t.UTC()
		}
		rows = append(rows, r)
	}
	usable := rows[:0]
	for _, r := range rows {
		if freq[r.Sequence] == 1 {
			usable = append(usable, r)
		}
	}
	if len(usable) < 2 {
		return usable
	}
	sort.Slice(usable, func(i, j int) bool {
		a, b := usable[i], usable[j]
		if a.at.IsZero() != b.at.IsZero() {
			return !a.at.IsZero()
		}
		if a.at.Equal(b.at) {
			return a.Sequence < b.Sequence
		}
		return a.at.Before(b.at)
	})
	return usable
}

func receiptNoun(n uint64, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func appendFileReceipts(w *strings.Builder, data json.RawMessage) {
	var f receiptPanel
	decoded := json.Unmarshal(data, &f) == nil
	if !decoded {
		// Keep independently readable rows when a summary field is malformed.
		var detail struct {
			Recent *receiptList `json:"recent"`
		}
		if json.Unmarshal(data, &detail) != nil {
			detail.Recent = nil
		}
		f = receiptPanel{Recent: detail.Recent}
	}
	listOK := f.Recent != nil && f.Recent[16] == nil
	returned := 0
	var usable []recentFileReceipt
	if listOK {
		for returned < 16 && f.Recent[returned] != nil {
			returned++
		}
		if returned > 0 {
			usable = decodeReceipts(f.Recent[:returned])
		}
	}
	total := "paths unknown"
	summaryOK := decoded && f.agrees(returned, usable)
	if returned == 0 {
		w.Grow(144)
	} else {
		w.Grow(260 + len(usable)*165)
	}
	if summaryOK {
		if returned > 0 {
			total = strconv.FormatUint(*f.Paths, 10) + " " + receiptNoun(*f.Paths, "path", "paths")
		}
		fmt.Fprintf(w, "  FILE HISTORY  %d %s, %d %s, %d/%d with process, %d without path, %d uncertain %s\n",
			*f.Reappeared, receiptNoun(*f.Reappeared, "return", "returns"),
			*f.Paths, receiptNoun(*f.Paths, "path", "paths"),
			*f.WithProcess, *f.Seen, *f.Unidentified,
			*f.Uncertain, receiptNoun(*f.Uncertain, "path", "paths"))
	} else {
		f.Seen = nil
		w.WriteString("  File evidence unknown (summary unavailable)\n")
	}
	if !listOK || returned == 0 && (!summaryOK || *f.Paths > 0) {
		w.WriteString("  File details unavailable\n")
		return
	}
	if returned == 0 {
		w.WriteString("  No file paths reported in this window.\n")
		return
	}
	fmt.Fprintf(w, "  Latest per path by receipt time (UTC), current run\n  %d shown / %d returned / %s\n", len(usable), returned, total)
	if omitted := returned - len(usable); omitted != 0 {
		fmt.Fprintf(w, "  Incomplete file row or repeated reference (%d omitted)\n", omitted)
	}
	for _, r := range usable {
		r.print(w, f.Seen)
	}
	w.WriteString("  Review only. File ancestry and quarantine unconfirmed here.\n")
}

// Preserve only references explicitly supplied for this group. The list
// can include non-file records. Do not join by time, pathname or writer.
func renderReportedFileReferences(w io.Writer, refs []uint64, samples int) {
	fmt.Fprintf(w, "    Current run, %d of %d observations", len(refs), samples)
	for _, ref := range refs {
		fmt.Fprintf(w, " #%d", ref)
	}
	fmt.Fprintln(w)
}

func validReceiptReferences(refs []uint64) bool {
	seen := make(map[uint64]bool, len(refs))
	for _, ref := range refs {
		if ref == 0 || seen[ref] {
			return false
		}
		seen[ref] = true
	}
	return true
}

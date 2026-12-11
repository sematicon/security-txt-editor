// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package securitytxt

import "sort"

// Severity classifies a validation finding.
type Severity string

const (
	// SeverityError marks a violation of a MUST / REQUIRED rule. A file with
	// errors is not RFC 9116 compliant.
	SeverityError Severity = "error"
	// SeverityWarning marks a violation of a SHOULD / RECOMMENDED rule or a
	// construct that is likely to be a mistake.
	SeverityWarning Severity = "warning"
	// SeverityInfo is a hint or best-practice suggestion.
	SeverityInfo Severity = "info"
)

// Issue is a single finding produced by the parser or the validator.
type Issue struct {
	Severity Severity `json:"severity"`
	// Code is a stable machine readable identifier, e.g. "contact.missing".
	Code string `json:"code"`
	// Field is the canonical field name the issue refers to, if any.
	Field string `json:"field,omitempty"`
	// Index is the position of the offending field in Document.Fields, or -1
	// when the issue is not tied to one specific field.
	Index int `json:"index"`
	// Line is the 1-based source line, or 0 if unknown.
	Line int `json:"line,omitempty"`
	// Params holds the values substituted into the message template; the
	// web UI uses Code and Params to show a translated message.
	Params Params `json:"params,omitempty"`
	// Message is the human-readable English explanation.
	Message string `json:"message"`
	// Reference names the normative source, e.g. "RFC 9116 §2.5.5".
	Reference string `json:"reference,omitempty"`
}

// HasErrors reports whether any issue has SeverityError.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == SeverityError {
			return true
		}
	}
	return false
}

// severityRank orders severities from most to least important.
func severityRank(s Severity) int {
	switch s {
	case SeverityError:
		return 0
	case SeverityWarning:
		return 1
	default:
		return 2
	}
}

// SortIssues orders issues by severity, then by field index, then by code,
// giving a stable presentation in the UI and the CLI.
func SortIssues(issues []Issue) {
	sort.SliceStable(issues, func(a, b int) bool {
		ra, rb := severityRank(issues[a].Severity), severityRank(issues[b].Severity)
		if ra != rb {
			return ra < rb
		}
		if issues[a].Index != issues[b].Index {
			return issues[a].Index < issues[b].Index
		}
		return issues[a].Code < issues[b].Code
	})
}

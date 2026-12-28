// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package sarif

import "encoding/json"

// The subset of SARIF 2.1.0 that scan-engine §6.1 maps. Field order is the
// order of the JSON output; optional members are omitted when empty.

// Log is a SARIF log file.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is the result of one unit.
type Run struct {
	Tool               Tool                  `json:"tool"`
	AutomationDetails  AutomationDetails     `json:"automationDetails"`
	OriginalURIBaseIDs map[string]BaseID     `json:"originalUriBaseIds,omitempty"`
	Invocations        []Invocation          `json:"invocations"`
	Results            []Result              `json:"results"`
	Properties         map[string]RunSecruna `json:"properties"`
}

// Tool holds the driver.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes Secruna Scan and the rules that produced a result.
type Driver struct {
	Name            string       `json:"name"`
	Version         string       `json:"version"`
	SemanticVersion string       `json:"semanticVersion"`
	InformationURI  string       `json:"informationUri"`
	Rules           []Descriptor `json:"rules"`
}

// Descriptor is a reportingDescriptor of one rule.
type Descriptor struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     Text           `json:"shortDescription"`
	FullDescription      Text           `json:"fullDescription"`
	Help                 Help           `json:"help"`
	HelpURI              string         `json:"helpUri"`
	DefaultConfiguration Configuration  `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

// Text is a message or description with plain text only.
type Text struct {
	Text string `json:"text"`
}

// Help is the help of a rule, plain and Markdown.
type Help struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

// Configuration is the default configuration of a rule.
type Configuration struct {
	Level string `json:"level"`
}

// AutomationDetails carries the category of the run.
type AutomationDetails struct {
	ID string `json:"id"`
}

// BaseID describes a URI base without giving its absolute URI.
type BaseID struct {
	Description Text `json:"description"`
}

// Invocation is the run of the tool with its notifications.
type Invocation struct {
	ExecutionSuccessful bool           `json:"executionSuccessful"`
	ExitCode            int            `json:"exitCode"`
	Notifications       []Notification `json:"toolExecutionNotifications"`
}

// Notification is one diagnostic.
type Notification struct {
	Descriptor DescriptorRef `json:"descriptor"`
	Level      string        `json:"level"`
	Message    Text          `json:"message"`
	Locations  []Location    `json:"locations,omitempty"`
}

// DescriptorRef names a notification descriptor by id.
type DescriptorRef struct {
	ID string `json:"id"`
}

// Result is one finding.
type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Text              `json:"message"`
	Locations           []Location        `json:"locations"`
	RelatedLocations    []Location        `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          ResultProperties  `json:"properties"`
	Suppressions        []Suppression     `json:"suppressions,omitempty"`
}

// ResultProperties is the property bag of a result.
type ResultProperties struct {
	Confidence       string          `json:"confidence"`
	ASI              []string        `json:"asi"`
	Scope            string          `json:"scope"`
	GitTracked       *bool           `json:"git_tracked"`
	SecrunaSeverity  string          `json:"secruna_severity"`
	SecuritySeverity string          `json:"security-severity,omitempty"`
	Unit             string          `json:"unit"`
	FindingID        string          `json:"finding_id"`
	Evidence         json.RawMessage `json:"evidence,omitempty"`
}

// Location is a physical location, optionally with an id and a message
// (related locations).
type Location struct {
	ID               int              `json:"id,omitempty"`
	Message          *Text            `json:"message,omitempty"`
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation is a unit-relative file and region.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation is a URI relative to %SRCROOT%, or in the user run an
// absolute file:// URI without a base.
type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// Region is a line range with optional columns.
type Region struct {
	StartLine   int `json:"startLine,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

// Suppression is the SARIF form of a scan-configuration suppression.
type Suppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

// RunSecruna is properties.secruna of a run.
type RunSecruna struct {
	Schema       string                    `json:"schema"`
	RulesVersion string                    `json:"rules_version"`
	FeedVersion  *int                      `json:"feed_version"`
	Coverage     map[string]CoverageStatus `json:"coverage"`
	NotAssessed  []string                  `json:"not_assessed"`
}

// CoverageStatus is the status and finding count of one ASI category in the
// unit of the run.
type CoverageStatus struct {
	Status   string `json:"status"`
	Findings int    `json:"findings"`
}

// Rule is the rule-file metadata the renderer needs for a reportingDescriptor
// (scan-engine §4.2). A rule absent from Options.Rules is described from
// its first finding instead.
type Rule struct {
	ID             string
	Name           string // PascalCase sarif name; derived from Title when empty
	Title          string
	Checks         string // description.checks
	Rationale      string
	FalsePositives string
	Remediation    string
	References     []string
	Severity       string // default severity
	Confidence     string // default confidence
	Target         string
	ASI            []string
}

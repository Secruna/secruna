// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
)

// Detectors is a static table of detectors by name (scan-engine §4.8):
// it is built once from a fixed list and never changes; there are no
// plug-ins. The zero Detectors has no detector.
type Detectors struct {
	byName map[string]Detector
	// abandoned counts, per detector, the calls that passed their deadline
	// and have not returned; every copy of the table shares the counters.
	abandoned map[string]*atomic.Int32
}

var errDetectorTable = errors.New("rules: a detector is nil, unnamed or registered twice")

// NewDetectors builds the table. A nil detector, an empty name or a name
// given twice is an error and no table.
func NewDetectors(ds ...Detector) (Detectors, error) {
	set := Detectors{byName: map[string]Detector{}, abandoned: map[string]*atomic.Int32{}}
	for _, d := range ds {
		if d == nil || d.Name() == "" {
			return Detectors{}, errDetectorTable
		}
		if _, dup := set.byName[d.Name()]; dup {
			return Detectors{}, errDetectorTable
		}
		set.byName[d.Name()] = d
		set.abandoned[d.Name()] = &atomic.Int32{}
	}
	return set, nil
}

// BuiltinDetectors returns the static detectors of this binary (§4.9). Every
// call returns the same table, so that the abandoned calls of a detector are
// counted for the whole process.
func BuiltinDetectors() Detectors {
	byName, abandoned := builtinDetectors()
	return Detectors{byName: byName, abandoned: abandoned}
}

var builtinDetectors = sync.OnceValues(func() (map[string]Detector, map[string]*atomic.Int32) { //nolint:gochecknoglobals // static table, built once; a hung goroutine belongs to the process, so its counter does too
	byName := map[string]Detector{
		"azure_agent_exposure":        AzureAgentExposure{},
		"azure_job_token":             AzureJobToken{},
		"azure_logging_commands":      azureLogging{},
		"azure_secret_exposure":       AzureSecretExposure{},
		"azure_untrusted_fetch":       AzureUntrustedFetch{},
		"azure_untrusted_text":        AzureUntrustedText{},
		"bitbucket_bypass":            BitbucketBypass{},
		"bitbucket_oidc":              BitbucketOIDC{},
		"bitbucket_secret_exposure":   BitbucketSecretExposure{},
		"bitbucket_unpinned":          BitbucketUnpinned{},
		"bitbucket_untrusted_fetch":   BitbucketUntrustedFetch{},
		"bitbucket_untrusted_text":    BitbucketUntrustedText{},
		"circleci_bypass":             CircleCIBypass{},
		"circleci_oidc":               CircleCIOIDC{},
		"circleci_secret_exposure":    CircleCISecretExposure{},
		"circleci_unpinned":           CircleCIUnpinned{},
		"circleci_untrusted_fetch":    CircleCIUntrustedFetch{},
		"circleci_untrusted_text":     CircleCIUntrustedText{},
		"client_version_advisory":     ClientVersionAdvisory{},
		"config_changed":              ConfigChanged{},
		"feed_match":                  KnownBadFeed{},
		"gha_agent_exposure":          ghaExposure{},
		"gha_secret_exposure":         GHASecretExposure{},
		"gha_untrusted_checkout":      GHAUntrustedCheckout{},
		"gha_untrusted_interpolation": GHAInterpolation{},
		"azure_bypass":                AzureBypass{},
		"azure_unpinned":              AzureUnpinned{},
		"gitlab_agent_bypass":         GitLabAgentBypass{},
		"gitlab_agent_exposure":       GitLabAgentExposure{},
		"gitlab_agent_unpinned":       GitLabAgentUnpinned{},
		"gitlab_id_token":             GitLabIDToken{},
		"gitlab_secret_exposure":      GitLabSecretExposure{},
		"gitlab_untrusted_fetch":      GitLabUntrustedFetch{},
		"gitlab_untrusted_text":       GitLabUntrustedText{},
		"lock_drift":                  LockDriftDetector{},
		"mcp_shadowing":               MCPShadowing{},
		"mcp_tool_text":               MCPToolText{},
	}
	abandoned := map[string]*atomic.Int32{}
	for name := range byName {
		abandoned[name] = &atomic.Int32{}
	}
	return byName, abandoned
})

// BuiltinLists returns the embedded data lists as detectors read them
// (scan-engine §4.11); none when they do not load (TestDataLists).
func BuiltinLists() DataLists {
	lists := map[string][]string{}
	for _, name := range BuiltinListNames() {
		lists[name] = BuiltinListValues(name)
	}
	return NewDataLists(lists)
}

// Lookup returns the detector of a name.
func (s Detectors) Lookup(name string) (Detector, bool) {
	d, ok := s.byName[name]
	return d, ok
}

// Names returns the detector names in lexical order.
func (s Detectors) Names() []string { return slices.Sorted(maps.Keys(s.byName)) }

// Registry returns what the load-time checks of scan-engine §4.15 look
// up: the names of lists and, per detector, its CheckParams over lists. A
// CheckParams that panics rejects the rule.
func (s Detectors) Registry(lists DataLists) Registry {
	reg := Registry{Lists: lists.Names(), Detectors: map[string]func(map[string]any) error{}}
	for name, d := range s.byName {
		reg.Detectors[name] = func(params map[string]any) (err error) {
			defer func() {
				if recover() != nil {
					err = errDetectorPanic
				}
			}()
			return d.CheckParams(params, lists)
		}
	}
	return reg
}

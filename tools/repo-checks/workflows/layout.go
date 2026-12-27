// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package workflows

import (
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// checkLayout compares the jobs that a YAML parser sees with the lines that
// the other rules read. Those rules find a job by its key at two spaces and
// the keys of a job at four, so any other form (another indentation, a quoted
// key, a job in flow style, a runs-on that decodes to other labels than its
// line shows) would pass them unread; here it is a violation of rule W7.
func checkLayout(lines []string, content string, report func(line int, rule, text string)) {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(content), &document); err != nil || len(document.Content) == 0 {
		report(1, RuleRunner, "the workflow is not valid YAML, so its jobs cannot be checked")

		return
	}

	line := func(key *yaml.Node) string { return stripComment(lines[key.Line-1]) }

	for _, top := range pairs(document.Content[0]) {
		if top.key.Value != "jobs" {
			continue
		}

		if !strings.HasPrefix(line(top.key), "jobs:") || top.value.Kind != yaml.MappingNode {
			report(top.key.Line, RuleRunner, "jobs: is written unquoted at the start of its line, with one block per job")
		}

		for _, job := range pairs(top.value) {
			if match := jobKey.FindStringSubmatch(line(job.key)); match == nil || match[1] != job.key.Value {
				report(job.key.Line, RuleRunner, "a job is written as an unquoted key at two spaces of indentation, alone on its line")
			}

			for _, field := range pairs(job.value) {
				if !strings.HasPrefix(line(field.key), "    "+field.key.Value+":") {
					report(field.key.Line, RuleRunner, "a key of a job is written unquoted at four spaces of indentation, on its own line")
				}

				if field.key.Value != "runs-on" {
					continue
				}

				_, text, _ := strings.Cut(line(field.key), ":")
				if !slices.Equal(decodedLabels(field.value), lineLabels(strings.TrimSpace(text))) {
					report(field.key.Line, RuleRunner, "runs-on is one plain label or a flow list on one line, without tags or escapes; runner groups are not permitted")
				}
			}
		}
	}
}

// lineLabels reads the labels of a runs-on value as its line shows them.
func lineLabels(value string) []string {
	labels := []string{value}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		labels = strings.Split(strings.Trim(value, "[]"), ",")
	}

	for index, label := range labels {
		labels[index] = strings.Trim(strings.TrimSpace(label), `"'`)
	}

	return labels
}

// decodedLabels returns the labels of a decoded runs-on value: a scalar or a
// list of scalars. Any other form (a runner group, an alias) has none.
func decodedLabels(value *yaml.Node) []string {
	if value.Kind == yaml.ScalarNode {
		return []string{value.Value}
	}

	if value.Kind != yaml.SequenceNode {
		return nil
	}

	var labels []string

	for _, item := range value.Content {
		if item.Kind != yaml.ScalarNode {
			return nil
		}

		labels = append(labels, item.Value)
	}

	return labels
}

// checkDecodedSecrets applies rule W8 to the decoded values: an expression
// split over lines, an escaped one and a quoted "inherit" read a secret that
// no single line shows. Content that does not parse is reported by checkLayout.
func checkDecodedSecrets(content string, report func(line int, rule, text string)) {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(content), &document); err != nil {
		return
	}

	visit := func(node *yaml.Node, prefix string) {
		if node.Kind == yaml.ScalarNode && readsSecret(prefix+strings.Join(strings.Fields(node.Value), " ")) {
			report(node.Line, RuleForkCode, "a pull_request workflow runs the code of the change; it must not read a secret other than GITHUB_TOKEN, in any notation")
		}
	}

	var walk func(node *yaml.Node)

	walk = func(node *yaml.Node) {
		if node.Kind == yaml.MappingNode {
			for _, entry := range pairs(node) {
				visit(entry.key, "")
				visit(entry.value, entry.key.Value+": ")
				walk(entry.value)
			}

			return
		}

		for _, child := range node.Content {
			visit(child, "")
			walk(child)
		}
	}

	walk(&document)
}

type pair struct{ key, value *yaml.Node }

// pairs returns the entries of a mapping in the order of the file, repeated
// keys included; another kind of node has none.
func pairs(node *yaml.Node) []pair {
	if node.Kind != yaml.MappingNode {
		return nil
	}

	entries := make([]pair, 0, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		entries = append(entries, pair{node.Content[index], node.Content[index+1]})
	}

	return entries
}

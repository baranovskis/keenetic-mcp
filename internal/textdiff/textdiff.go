// Package textdiff compares two Keenetic configurations line by line.
package textdiff

import "strings"

// Lines splits configuration text, dropping comment lines: the router starts
// both files with "!" comments, a checksum among them, that always differ.
func Lines(text string) []string {
	var out []string
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "!") {
			continue
		}
		out = append(out, line)
	}
	return out
}

type op struct {
	kind byte // ' ', '-' or '+'
	text string
}

// maxCells bounds the comparison table. A home router's configuration is a
// few hundred lines; past this, a coarser comparison is used.
const maxCells = 16 << 20

func diff(a, b []string) []op {
	n, m := len(a), len(b)
	if (n+1)*(m+1) > maxCells {
		return coarse(a, b)
	}
	// lcs[i][j]: the longest common subsequence of a[i:] and b[j:].
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, op{' ', a[i]})
			i, j = i+1, j+1
		case lcs[i+1][j] >= lcs[i][j+1]:
			ops = append(ops, op{'-', a[i]})
			i++
		default:
			ops = append(ops, op{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{'-', a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, op{'+', b[j]})
	}
	return ops
}

func coarse(a, b []string) []op {
	inA, inB := map[string]bool{}, map[string]bool{}
	for _, l := range a {
		inA[l] = true
	}
	for _, l := range b {
		inB[l] = true
	}
	var ops []op
	for _, l := range a {
		if !inB[l] {
			ops = append(ops, op{'-', l})
		}
	}
	for _, l := range b {
		if !inA[l] {
			ops = append(ops, op{'+', l})
		}
	}
	return ops
}

// Format lists the changed lines, each run of changes under the top-level
// block it belongs to ("interface Bridge0", "ip hotspot"), so a change to an
// indented line can be read without the rest of the file. Every output line
// goes through clean first, which is where secrets are masked.
func Format(a, b []string, clean func(string) string) string {
	var out strings.Builder
	header, shown := "", ""
	for _, o := range diff(a, b) {
		if !strings.HasPrefix(o.text, " ") && !strings.HasPrefix(o.text, "\t") {
			header = o.text
		}
		if o.kind == ' ' {
			continue
		}
		if header != shown && header != o.text {
			out.WriteString("@@ " + clean(header) + "\n")
		}
		shown = header
		out.WriteString(string(o.kind) + " " + clean(o.text) + "\n")
	}
	return out.String()
}

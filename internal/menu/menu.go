// Package menu is a plain-text checklist that works over SSH, serial
// consoles, RDP and minimal terminals (no curses, no mouse).
package menu

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"ircollect/internal/profile"
)

// Choose shows the categories and lets the operator toggle them. It returns
// the chosen categories in display order, or ok=false if the operator quit.
func Choose(in io.Reader, out io.Writer, cats []profile.Selected, isAdmin bool) (chosen []profile.Selected, ok bool) {
	on := make([]bool, len(cats))
	for i, c := range cats {
		on[i] = c.Category.Default
	}
	rd := bufio.NewReader(in)
	show := func() {
		fmt.Fprintln(out)
		last := ""
		for i, c := range cats {
			if c.Profile.Name != last {
				fmt.Fprintf(out, "  %s\n", c.Profile.Name)
				last = c.Profile.Name
			}
			mark := " "
			if on[i] {
				mark = "x"
			}
			flags := ""
			if c.Category.RequiresAdmin && !isAdmin {
				flags += "  [needs admin/root]"
			}
			if c.Category.Warning != "" {
				flags += "  [!]"
			}
			fmt.Fprintf(out, "   %2d [%s] %-34s %s%s\n", i+1, mark, c.Category.Name, short(c.Category.Description, 60), flags)
		}
		fmt.Fprintln(out)
		fmt.Fprintln(out, "  Type numbers to toggle (e.g. 3 5-7), a = all, n = none, d = defaults,")
		fmt.Fprintln(out, "  i <n> = details, Enter = start collection, q = quit")
	}
	show()
	for {
		fmt.Fprint(out, "> ")
		line, err := rd.ReadString('\n')
		line = strings.TrimSpace(line)
		if err != nil && line == "" {
			return nil, false
		}
		switch {
		case line == "":
			for i, c := range cats {
				if on[i] {
					chosen = append(chosen, c)
				}
			}
			if len(chosen) == 0 {
				fmt.Fprintln(out, "  Nothing selected.")
				continue
			}
			for _, c := range chosen {
				if c.Category.Warning != "" {
					fmt.Fprintf(out, "  ! %s: %s\n", c.Category.Name, c.Category.Warning)
				}
			}
			return chosen, true
		case line == "q":
			return nil, false
		case line == "a":
			for i := range on {
				on[i] = true
			}
		case line == "n":
			for i := range on {
				on[i] = false
			}
		case line == "d":
			for i, c := range cats {
				on[i] = c.Category.Default
			}
		case strings.HasPrefix(line, "i"):
			n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
			if err != nil || n < 1 || n > len(cats) {
				fmt.Fprintln(out, "  usage: i <number>")
				continue
			}
			details(out, cats[n-1])
			continue
		default:
			idx, err := ParseRanges(line, len(cats))
			if err != nil {
				fmt.Fprintln(out, "  "+err.Error())
				continue
			}
			for _, i := range idx {
				on[i] = !on[i]
			}
		}
		show()
	}
}

func details(out io.Writer, c profile.Selected) {
	fmt.Fprintf(out, "\n  %s (%s)\n  %s\n", c.Category.Name, c.Key(), c.Category.Description)
	if c.Category.Warning != "" {
		fmt.Fprintf(out, "  Warning: %s\n", c.Category.Warning)
	}
	for _, it := range c.Category.Items {
		what := it.Cmd
		switch it.Type {
		case "files":
			what = strings.Join(it.Paths, ", ")
		case "tool":
			what = strings.Join(it.Tool, " | ") + " " + it.Args
		}
		fmt.Fprintf(out, "    - %-32s %s\n", it.Name, short(strings.ReplaceAll(what, "\n", " "), 90))
	}
	fmt.Fprintln(out)
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// ParseRanges turns "1 3 5-7" into zero-based indexes.
func ParseRanges(s string, max int) ([]int, error) {
	var out []int
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
		lo, hi, isRange := strings.Cut(tok, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil, fmt.Errorf("not a number: %q", tok)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return nil, fmt.Errorf("not a range: %q", tok)
			}
		}
		if a < 1 || b > max || a > b {
			return nil, fmt.Errorf("out of range: %q (1-%d)", tok, max)
		}
		for i := a; i <= b; i++ {
			out = append(out, i-1)
		}
	}
	return out, nil
}

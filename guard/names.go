package guard

import (
	"regexp"
	"strings"
)

var (
	reVersion = regexp.MustCompile(`^v\d{1,2}(\.\d{1,2})?$`)
	reSuffix  = regexp.MustCompile(`(?i)[_-]?(ids?|no|num|number|uuid)$`)
)

func param(s string) bool { return strings.HasPrefix(s, "{") }

func Shape(path string) string  { return rewrite(path, false) }
func Family(path string) string { return rewrite(path, true) }

func rewrite(path string, family bool) string {
	var out []string
	for _, s := range strings.Split(path, "/") {
		switch {
		case s == "":
			continue
		case param(s):
			s = "{}"
		case family && reVersion.MatchString(s):
			s = "v*"
		}
		out = append(out, s)
	}
	return "/" + strings.Join(out, "/")
}

func singular(s string) string {
	s = strings.ToLower(s)
	switch {
	case strings.HasSuffix(s, "ies") && len(s) > 4:
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") && len(s) > 3:
		return s[:len(s)-1]
	}
	return s
}

func routeNoun(path string, before int) string {
	parts := strings.Split(path, "/")
	if before < 0 || before > len(parts) {
		before = len(parts)
	}
	for i := before - 1; i >= 0; i-- {
		if s := parts[i]; s != "" && !param(s) && !reVersion.MatchString(s) {
			return singular(s)
		}
	}
	return "object"
}

func FieldNoun(path, field string) string {
	parts := strings.Split(strings.ReplaceAll(field, "[]", ""), ".")
	for i := len(parts) - 1; i >= 0; i-- {
		if bare := strings.Trim(reSuffix.ReplaceAllString(parts[i], ""), "_-"); bare != "" {
			return singular(bare)
		}
	}
	return routeNoun(path, -1)
}

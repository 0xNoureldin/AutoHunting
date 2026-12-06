package runner

import "strings"

// ExtractNpmPackages returns the unique npm package names ("name" or
// "@scope/name") that follow node_modules in text, sorted. It understands
// POSIX and Windows paths, JS-escaped backslashes, webpack module ids
// ("webpack:///./node_modules/react/index.js") and nested/pnpm layouts
// (every node_modules segment yields its package).
func ExtractNpmPackages(text string) []string {
	set := map[string]struct{}{}
	npmPackagesInto(text, set)
	return sortedKeys(set)
}

func npmPackagesInto(text string, set map[string]struct{}) {
	if !strings.Contains(text, "node_modules") {
		return
	}
	for _, m := range NodeModulesRegex.FindAllStringSubmatch(text, -1) {
		if name := normalizeNpmName(m[1]); name != "" {
			set[name] = struct{}{}
		}
	}
}

func normalizeNpmName(raw string) string {
	name := strings.NewReplacer("%2F", "/", "%2f", "/", "\\", "/").Replace(raw)
	for strings.Contains(name, "//") {
		name = strings.ReplaceAll(name, "//", "/")
	}
	name = strings.TrimRight(name, ".-~")
	if name == "" || strings.HasSuffix(name, "/") {
		return ""
	}
	if strings.HasPrefix(name, "@") && !strings.Contains(name, "/") {
		return "" // a scope without a package
	}
	return name
}

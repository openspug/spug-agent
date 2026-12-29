package discovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type node struct {
	Directive
	open, close int
	children    []node
	incomplete  bool
}

var malformed = errors.New("unbalanced configuration")
var quantifier = regexp.MustCompile(`^\{[0-9]+(,[0-9]*)?\}`)
var luaString = regexp.MustCompile(`^\[=*\[`)

// Embedded scripts are opaque. Count braces outside strings and comments,
// keeping the complete source span but never interpreting script as config.
func scriptClose(raw []byte, open int, name string) int {
	lua, js := strings.HasSuffix(name, "_by_lua_block"), strings.HasPrefix(name, "js_")
	depth := 1
	var quote byte
	for i := open + 1; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`' && !lua:
			quote = c
		case lua && c == '[':
			token := luaString.Find(raw[i:])
			if token == nil {
				continue
			}
			end := bytes.Index(raw[i+len(token):], bytes.ReplaceAll(token, []byte("["), []byte("]")))
			if end < 0 {
				return -1
			}
			i += 2*len(token) + end - 1
		case js && bytes.HasPrefix(raw[i:], []byte("/*")):
			end := bytes.Index(raw[i+2:], []byte("*/"))
			if end < 0 {
				return -1
			}
			i += end + 3
		case lua && bytes.HasPrefix(raw[i:], []byte("--")), js && bytes.HasPrefix(raw[i:], []byte("//")), name == "perl_set" && c == '#':
			if lua && luaString.Match(raw[i+2:]) {
				i++ // The long comment body uses Lua's long string delimiters.
				continue
			}
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// Keep exact source offsets. Quoted values, escapes, comments and ${variables}
// must never introduce a block boundary or end a directive.
func parseBlocks(raw []byte, path string, lines bool) ([]node, error) {
	stack := []*node{{}}
	var fields []string
	var word strings.Builder
	var quote byte
	start := -1
	flush := func() {
		if word.Len() > 0 {
			fields = append(fields, word.String())
			word.Reset()
		}
	}
	for i := 0; i <= len(raw); i++ {
		c := byte('\n')
		if i < len(raw) {
			c = raw[i]
		}
		if c == '\\' && i+1 < len(raw) {
			if start < 0 {
				start = i
			}
			i++
			if raw[i] != '\n' {
				word.WriteByte(raw[i])
			}
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			if start < 0 {
				start = i
			}
			quote = c
			continue
		case '#':
			if word.Len() == 0 {
				for i < len(raw) && raw[i] != '\n' {
					i++
				}
				c = '\n'
			}
		case '{':
			if !lines && len(fields) > 0 && word.Len() > 0 {
				if q := quantifier.Find(raw[i:]); q != nil {
					word.Write(q)
					i += len(q) - 1
					continue
				}
			}
			if i > 0 && raw[i-1] == '$' || lines && i+1 < len(raw) && raw[i+1] != ' ' && raw[i+1] != '\n' && raw[i+1] != '\r' {
				if end := bytes.IndexByte(raw[i:], '}'); end >= 0 {
					if start < 0 {
						start = i
					}
					word.Write(raw[i : i+end+1])
					i += end
					continue
				}
			}
		}
		if !strings.ContainsRune(" \r\n\t;{}", rune(c)) {
			if start < 0 {
				start = i
			}
			word.WriteByte(c)
			continue
		}
		flush()
		if c != '{' && c != '}' && c != ';' && !(lines && c == '\n') {
			continue
		}
		top := stack[len(stack)-1]
		if len(fields) > 0 {
			if c == '}' && !lines {
				return nil, malformed
			}
			end := i
			if c == ';' {
				end++
			}
			n := node{Directive: Directive{Name: strings.ToLower(fields[0]), Args: fields[1:], Path: path, Start: start, End: end}}
			top.children = append(top.children, n)
			if c == '{' {
				if len(stack) > 128 {
					return nil, malformed
				}
				child := &top.children[len(top.children)-1]
				child.open = i + 1
				if !lines && (strings.HasSuffix(n.Name, "_by_lua_block") || n.Name == "perl_set" || strings.HasPrefix(n.Name, "js_")) {
					i = scriptClose(raw, i, n.Name)
					if i < 0 {
						return nil, malformed
					}
					child.close, child.End = i, i+1
				} else {
					stack = append(stack, child)
				}
			}
		} else if c == '{' {
			if !lines {
				return nil, malformed
			}
			top.children = append(top.children, node{open: i + 1})
			stack = append(stack, &top.children[len(top.children)-1])
		}
		fields = nil
		start = -1
		if c == '}' {
			if len(stack) == 1 {
				return nil, malformed
			}
			top.close = i
			top.End = i + 1
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) != 1 || quote != 0 || len(fields) > 0 {
		return nil, malformed
	}
	return stack[0].children, nil
}

func parseApache(raw []byte, path string) ([]node, error) {
	root := &node{}
	stack := []*node{root}
	for start := 0; start < len(raw); {
		end := start
		for end < len(raw) {
			n := bytes.IndexByte(raw[end:], '\n')
			if n < 0 {
				end = len(raw)
				break
			}
			end += n + 1
			if end < 2 || raw[end-2] != '\\' {
				break
			}
		}
		line := strings.TrimSpace(string(raw[start:end]))
		pos := start + bytes.Index(raw[start:end], []byte(line))
		start = end
		if line == "" || line[0] == '#' {
			continue
		}
		top := stack[len(stack)-1]
		block := line[0] == '<'
		if block && !strings.HasSuffix(line, ">") {
			return nil, malformed
		}
		if strings.HasPrefix(line, "</") {
			if len(stack) == 1 || !strings.EqualFold(line[2:len(line)-1], top.Name) {
				return nil, malformed
			}
			top.close, top.End = pos, pos+len(line)
			stack = stack[:len(stack)-1]
			continue
		}
		last := pos + len(line)
		if block {
			line = line[1 : len(line)-1]
		}
		fields := strings.Fields(strings.ReplaceAll(line, "\\\n", " "))
		if len(fields) == 0 {
			return nil, malformed
		}
		for i := range fields {
			fields[i] = strings.Trim(fields[i], "\"'")
		}
		n := node{Directive: Directive{Name: strings.ToLower(fields[0]), Args: fields[1:], Path: path, Start: pos, End: last}}
		top.children = append(top.children, n)
		if block {
			if len(stack) > 128 {
				return nil, malformed
			}
			child := &top.children[len(top.children)-1]
			child.open = last
			stack = append(stack, child)
		}
	}
	if len(stack) != 1 {
		return nil, malformed
	}
	return root.children, nil
}

type parser struct {
	*scanner
	inst     Instance
	files    map[string][]byte
	active   map[string]bool
	ordinals map[string]int
	total    int
}

func (p *parser) file(path string) ([]node, bool) {
	real, err := p.resolve(path)
	if err != nil {
		p.configError(path, err)
		return nil, false
	}
	if p.root == "/" && (!p.trusted(real) || !p.trusted(filepath.Dir(path))) {
		p.skip("UNTRUSTED_CONFIG", path)
		return nil, false
	}
	if p.active[real] || len(p.active) >= 32 {
		p.skip("INCLUDE_LOOP", real)
		return nil, false
	}
	p.seen[real] = true
	p.active[real] = true
	defer delete(p.active, real)
	data, ok := p.files[real]
	if !ok {
		data, err = p.read(real, 4<<20)
		if err != nil {
			p.configError(real, err)
			return nil, false
		}
		p.files[real] = data
	}
	p.total += len(data)
	if p.total > 32<<20 {
		p.skip("CONFIG_TOO_LARGE", real)
		return nil, false
	}
	var nodes []node
	if p.inst.Type == "apache" {
		nodes, err = parseApache(data, real)
	} else {
		nodes, err = parseBlocks(data, real, p.inst.Type == "caddy")
	}
	if err != nil {
		p.skip("PARSE_ERROR", real)
		return nil, false
	}
	return p.expand(nodes)
}

func (p *parser) paths(path, source string) []string {
	if filepath.IsAbs(path) {
		// 1Panel commonly mounts the host's .../1panel/www at /www.
		if base, _, ok := strings.Cut(source, "/1panel/"); ok && strings.HasPrefix(path, "/www/") {
			return []string{filepath.Join(base, "1panel", path), p.absolute(path)}
		}
		return []string{p.absolute(path)}
	}
	var paths []string
	for _, base := range []string{filepath.Dir(p.inst.Config), p.inst.Prefix, filepath.Dir(source)} {
		if base != "" {
			candidate := filepath.Join(base, path)
			if len(paths) == 0 || paths[len(paths)-1] != candidate {
				paths = append(paths, candidate)
			}
		}
	}
	return paths
}

func (p *parser) reference(name, path string) string {
	if strings.Contains(name, "$") || strings.HasPrefix(name, "data:") {
		p.skip("DYNAMIC_CONFIG_UNSUPPORTED", path)
		return ""
	}
	paths := p.paths(name, path)
	for _, f := range paths {
		if _, err := p.resolve(f); err == nil {
			return f
		}
	}
	return paths[0]
}

// An unresolved include only invalidates its containing blocks. Sibling
// vhosts remain discoverable, with their original ordinals and offsets.
func (p *parser) expand(nodes []node) ([]node, bool) {
	complete := true
	var out []node
	for _, n := range nodes {
		if n.open > 0 {
			children, ok := p.expand(n.children)
			n.children, n.incomplete = children, !ok
			complete = complete && ok
		}
		out = append(out, n)
		if n.Name != "include" && n.Name != "includeoptional" && !(n.Name == "import" && p.inst.Type == "caddy") {
			continue
		}
		if len(n.Args) != 1 || strings.Contains(n.Args[0], "$") {
			p.skip("DYNAMIC_CONFIG_UNSUPPORTED", n.Path)
			complete = false
			continue
		}
		var matches []string
		for _, path := range p.paths(n.Args[0], n.Path) {
			rel, err := filepath.Rel(p.root, path)
			if err != nil || !filepath.IsLocal(rel) {
				p.configError(path, os.ErrPermission)
				complete = false
				break
			}
			if !strings.ContainsAny(rel, "*?[") {
				// fs.Glob uses Stat for a literal pattern, which would reject
				// an absolute symlink before file can check its real target.
				if _, e := os.Lstat(path); e == nil {
					matches = []string{rel}
					break
				} else if !os.IsNotExist(e) {
					p.configError(path, e)
					complete = false
					break
				}
				continue
			}
			dir := filepath.Dir(path)
			if p.root == "/" && !strings.ContainsAny(dir, "*?[") && p.exists(dir) && !p.trusted(dir) {
				p.skip("UNTRUSTED_CONFIG", dir)
				complete = false
			}
			matches, err = fs.Glob(p.fs.FS(), rel)
			if err != nil {
				p.skip("PARSE_ERROR", n.Path)
				complete = false
				break
			}
			if len(matches) > 0 {
				break
			}
		}
		if len(matches) == 0 && n.Name == "include" && !strings.ContainsAny(n.Args[0], "*?[") {
			p.skip("CONFIG_UNREADABLE", n.Args[0])
			complete = false
		}
		for _, m := range matches {
			included, ok := p.file(p.absolute(m))
			out = append(out, included...)
			complete = complete && ok
		}
	}
	return out, complete
}

func (s *scanner) parse(inst Instance, path string) {
	p := parser{scanner: s, inst: inst, files: map[string][]byte{}, active: map[string]bool{}, ordinals: map[string]int{}}
	if inst.Type != "nginx" && inst.Type != "apache" && inst.Type != "caddy" {
		s.seen[path] = true
		data, err := s.read(path, 4<<20)
		if err != nil {
			s.configError(path, err)
			return
		}
		p.files[path] = data
		p.other(path, data)
		return
	}
	nodes, _ := p.file(path)
	if inst.Type == "caddy" {
		p.caddy(nodes)
		return
	}
	p.web(nodes, nil)
}

func certDirective(name string) bool {
	switch name {
	case "ssl_certificate", "ssl_certificate_key", "sslcertificatefile", "sslcertificatekeyfile":
		return true
	}
	return false
}

func (p *parser) web(nodes, inherited []node) {
	var defaults []node
	for _, n := range nodes {
		if certDirective(n.Name) {
			defaults = append(defaults, n)
		}
	}
	if len(defaults) == 0 {
		defaults = inherited
	}
	for _, n := range nodes {
		switch {
		case n.Name == "http" || p.inst.Type == "apache" && n.open > 0 && n.Name != "virtualhost":
			p.web(n.children, defaults)
		case n.Name == "server" && p.inst.Type == "nginx" && n.open > 0, n.Name == "virtualhost" && p.inst.Type == "apache":
			if n.incomplete {
				p.skip("UNREADABLE_VHOST", n.Path)
				p.localID(Vhost{Path: n.Path, Start: n.Start})
				continue
			}
			p.vhost(n, defaults)
		}
	}
	// Also inventory standalone vhost fragments without a server wrapper.
	for _, n := range nodes {
		if n.Name == "server_name" || n.Name == "servername" && p.inst.Type == "apache" && len(defaults) > 0 {
			p.vhost(node{Directive: Directive{Path: n.Path, End: len(p.files[n.Path])}, children: nodes}, nil)
			break
		}
	}
}

func (p *parser) local(n node) Vhost {
	raw := p.files[n.Path]
	v := Vhost{Path: n.Path, Start: n.Start, Open: n.open, Close: n.close, End: n.End, FileDigest: sha256.Sum256(raw)}
	h := sha256.New()
	h.Write(raw[n.Start:n.End])
	for _, d := range n.children {
		v.Directives = append(v.Directives, d.Directive)
		if d.Path != n.Path {
			h.Write(p.files[d.Path][d.Start:d.End])
		}
	}
	v.Site.ConfigDigest = hex.EncodeToString(h.Sum(nil))
	return v
}

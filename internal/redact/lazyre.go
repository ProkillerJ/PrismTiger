// Copyright (c) 2026 yetone (ported from https://github.com/yetone/magpie)
// Licensed under the MIT License. See LICENSE in this directory.

// Package lazyre holds a regular expression that is compiled the first
// time it is used, not when its package starts.
//
// magpie is one binary, so every package's init runs on every launch,
// `magpie statusline` (run by Claude Code on each message) included.
// Hundreds of package-level regexp.MustCompile calls cost several MB and
// milliseconds there for patterns that launch never reaches. An RE has
// the methods of *regexp.Regexp that magpie calls; Regexp returns the
// compiled one. A bad pattern panics on first use, so TestAllCompile in
// each converted package compiles every one before release.
package redact

import (
	"regexp"
	"sync"
)

// RE is a regexp compiled on first use. Safe for concurrent use.
type lazyRE struct {
	src  string
	once sync.Once
	re   *regexp.Regexp
}

var (
	lazyREAllMu sync.Mutex
	lazyREAll []*lazyRE
)

// New returns an RE for src. It does not compile it.
func newLazyRE(src string) *lazyRE {
	r := &lazyRE{src: src}
	lazyREAllMu.Lock()
	lazyREAll = append(lazyREAll, r)
	lazyREAllMu.Unlock()
	return r
}

// Of wraps an expression already compiled, for a field that holds both
// kinds.
func ofLazyRE(re *regexp.Regexp) *lazyRE {
	r := &lazyRE{src: re.String(), re: re}
	r.once.Do(func() {})
	return r
}

// MustAll compiles every RE made so far and returns how many there are,
// so a test fails on a bad pattern.
func MustCompileAll() int {
	lazyREAllMu.Lock()
	rs := append([]*lazyRE(nil), lazyREAll...)
	lazyREAllMu.Unlock()
	for _, r := range rs {
		r.Regexp()
	}
	return len(rs)
}

// Regexp returns the compiled expression, compiling it the first time.
func (r *lazyRE) Regexp() *regexp.Regexp {
	r.once.Do(func() { r.re = regexp.MustCompile(r.src) })
	return r.re
}

func (r *lazyRE) String() string                   { return r.src }
func (r *lazyRE) MatchString(s string) bool        { return r.Regexp().MatchString(s) }
func (r *lazyRE) Match(b []byte) bool              { return r.Regexp().Match(b) }
func (r *lazyRE) NumSubexp() int                   { return r.Regexp().NumSubexp() }
func (r *lazyRE) SubexpNames() []string            { return r.Regexp().SubexpNames() }
func (r *lazyRE) SubexpIndex(name string) int      { return r.Regexp().SubexpIndex(name) }
func (r *lazyRE) LiteralPrefix() (string, bool)    { return r.Regexp().LiteralPrefix() }
func (r *lazyRE) Find(b []byte) []byte             { return r.Regexp().Find(b) }
func (r *lazyRE) FindIndex(b []byte) []int         { return r.Regexp().FindIndex(b) }
func (r *lazyRE) FindSubmatch(b []byte) [][]byte   { return r.Regexp().FindSubmatch(b) }
func (r *lazyRE) FindSubmatchIndex(b []byte) []int { return r.Regexp().FindSubmatchIndex(b) }
func (r *lazyRE) FindString(s string) string       { return r.Regexp().FindString(s) }
func (r *lazyRE) FindStringIndex(s string) []int   { return r.Regexp().FindStringIndex(s) }
func (r *lazyRE) FindStringSubmatch(s string) []string {
	return r.Regexp().FindStringSubmatch(s)
}
func (r *lazyRE) FindStringSubmatchIndex(s string) []int {
	return r.Regexp().FindStringSubmatchIndex(s)
}
func (r *lazyRE) FindAll(b []byte, n int) [][]byte     { return r.Regexp().FindAll(b, n) }
func (r *lazyRE) FindAllIndex(b []byte, n int) [][]int { return r.Regexp().FindAllIndex(b, n) }
func (r *lazyRE) FindAllSubmatch(b []byte, n int) [][][]byte {
	return r.Regexp().FindAllSubmatch(b, n)
}
func (r *lazyRE) FindAllSubmatchIndex(b []byte, n int) [][]int {
	return r.Regexp().FindAllSubmatchIndex(b, n)
}
func (r *lazyRE) FindAllString(s string, n int) []string { return r.Regexp().FindAllString(s, n) }
func (r *lazyRE) FindAllStringIndex(s string, n int) [][]int {
	return r.Regexp().FindAllStringIndex(s, n)
}
func (r *lazyRE) FindAllStringSubmatch(s string, n int) [][]string {
	return r.Regexp().FindAllStringSubmatch(s, n)
}
func (r *lazyRE) FindAllStringSubmatchIndex(s string, n int) [][]int {
	return r.Regexp().FindAllStringSubmatchIndex(s, n)
}
func (r *lazyRE) ReplaceAll(src, repl []byte) []byte { return r.Regexp().ReplaceAll(src, repl) }
func (r *lazyRE) ReplaceAllLiteral(src, repl []byte) []byte {
	return r.Regexp().ReplaceAllLiteral(src, repl)
}
func (r *lazyRE) ReplaceAllFunc(src []byte, f func([]byte) []byte) []byte {
	return r.Regexp().ReplaceAllFunc(src, f)
}
func (r *lazyRE) ReplaceAllString(src, repl string) string {
	return r.Regexp().ReplaceAllString(src, repl)
}
func (r *lazyRE) ReplaceAllLiteralString(src, repl string) string {
	return r.Regexp().ReplaceAllLiteralString(src, repl)
}
func (r *lazyRE) ReplaceAllStringFunc(src string, f func(string) string) string {
	return r.Regexp().ReplaceAllStringFunc(src, f)
}
func (r *lazyRE) Split(s string, n int) []string { return r.Regexp().Split(s, n) }
func (r *lazyRE) Expand(dst, template, src []byte, match []int) []byte {
	return r.Regexp().Expand(dst, template, src, match)
}
func (r *lazyRE) ExpandString(dst []byte, template string, src string, match []int) []byte {
	return r.Regexp().ExpandString(dst, template, src, match)
}

package migrate

import (
	"strings"
)

// StripTopLevelTransactionControl removes top-level BEGIN / START TRANSACTION /
// COMMIT / END TRANSACTION statements so multi-statement SQL files can run safely
// inside a runner-managed transaction, without touching dollar-quoted blocks,
// string literals, or comments.
func StripTopLevelTransactionControl(src string) string {
	var out strings.Builder
	out.Grow(len(src))

	var stmt strings.Builder
	inSingleQuote := false
	inDoubleQuote := false
	inLineComment := false
	blockCommentDepth := 0
	dollarTag := ""

	flushStmt := func() {
		raw := stmt.String()
		stmt.Reset()
		if isTopLevelTxControl(raw) {
			return
		}
		out.WriteString(raw)
	}

	for i := 0; i < len(src); {
		if inLineComment {
			ch := src[i]
			stmt.WriteByte(ch)
			i++
			if ch == '\n' {
				inLineComment = false
			}
			continue
		}

		if blockCommentDepth > 0 {
			if i+1 < len(src) && src[i] == '/' && src[i+1] == '*' {
				blockCommentDepth++
				stmt.WriteString("/*")
				i += 2
				continue
			}
			if i+1 < len(src) && src[i] == '*' && src[i+1] == '/' {
				blockCommentDepth--
				stmt.WriteString("*/")
				i += 2
				continue
			}
			stmt.WriteByte(src[i])
			i++
			continue
		}

		if dollarTag != "" {
			if strings.HasPrefix(src[i:], dollarTag) {
				stmt.WriteString(dollarTag)
				i += len(dollarTag)
				dollarTag = ""
				continue
			}
			stmt.WriteByte(src[i])
			i++
			continue
		}

		if inSingleQuote {
			ch := src[i]
			stmt.WriteByte(ch)
			i++
			if ch == '\'' {
				if i < len(src) && src[i] == '\'' {
					stmt.WriteByte(src[i])
					i++
				} else {
					inSingleQuote = false
				}
			}
			continue
		}

		if inDoubleQuote {
			ch := src[i]
			stmt.WriteByte(ch)
			i++
			if ch == '"' {
				if i < len(src) && src[i] == '"' {
					stmt.WriteByte(src[i])
					i++
				} else {
					inDoubleQuote = false
				}
			}
			continue
		}

		if i+1 < len(src) && src[i] == '-' && src[i+1] == '-' {
			inLineComment = true
			stmt.WriteString("--")
			i += 2
			continue
		}
		if i+1 < len(src) && src[i] == '/' && src[i+1] == '*' {
			blockCommentDepth = 1
			stmt.WriteString("/*")
			i += 2
			continue
		}

		switch src[i] {
		case '\'':
			inSingleQuote = true
			stmt.WriteByte('\'')
			i++
		case '"':
			inDoubleQuote = true
			stmt.WriteByte('"')
			i++
		case '$':
			if tag := parseDollarTag(src[i:]); tag != "" {
				dollarTag = tag
				stmt.WriteString(tag)
				i += len(tag)
			} else {
				stmt.WriteByte('$')
				i++
			}
		case ';':
			stmt.WriteByte(';')
			i++
			flushStmt()
		default:
			stmt.WriteByte(src[i])
			i++
		}
	}

	if stmt.Len() > 0 {
		flushStmt()
	}
	return out.String()
}

func parseDollarTag(s string) string {
	if len(s) < 2 || s[0] != '$' {
		return ""
	}
	if s[1] == '$' {
		return "$$"
	}
	if !isIdentStart(s[1]) {
		return ""
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '$' {
			return s[:i+1]
		}
		if !isIdentChar(s[i]) {
			return ""
		}
	}
	return ""
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentChar(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func isTopLevelTxControl(raw string) bool {
	stripped := stripCommentsAndWhitespace(raw)
	stripped = strings.TrimSuffix(stripped, ";")
	upper := strings.ToUpper(strings.Join(strings.Fields(stripped), " "))
	switch upper {
	case "BEGIN", "BEGIN TRANSACTION", "BEGIN WORK", "START TRANSACTION",
		"COMMIT", "COMMIT TRANSACTION", "COMMIT WORK", "END", "END TRANSACTION", "END WORK":
		return true
	default:
		return false
	}
}

func stripCommentsAndWhitespace(s string) string {
	var out strings.Builder
	inLine := false
	blockDepth := 0
	for i := 0; i < len(s); {
		if inLine {
			if s[i] == '\n' {
				inLine = false
				out.WriteByte(' ')
			}
			i++
			continue
		}
		if blockDepth > 0 {
			if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
				blockDepth++
				i += 2
				continue
			}
			if i+1 < len(s) && s[i] == '*' && s[i+1] == '/' {
				blockDepth--
				out.WriteByte(' ')
				i += 2
				continue
			}
			i++
			continue
		}
		if i+1 < len(s) && s[i] == '-' && s[i+1] == '-' {
			inLine = true
			i += 2
			continue
		}
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			blockDepth = 1
			i += 2
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return strings.TrimSpace(out.String())
}

package fileextract

import "strconv"

// The operands and operators of a PDF content stream or character map: float64, pdfString, pdfName, pdfArray,
// pdfDict and pdfOperator.
type (
	pdfString   string
	pdfName     string
	pdfOperator string
	pdfArray    []any
	pdfDict     map[pdfName]any
)

const (
	pdfMaxNesting = 64
	// What one operator is given: a few bytes of a stream can be an operand that takes many times that to hold.
	pdfMaxOperands = 1 << 18
)

// pdfLexer reads one decoded stream. Bytes that form nothing are read as an operator nobody knows. It panics with
// ErrExtractionLimit when an operator has more operands than pdfMaxOperands.
type pdfLexer struct {
	data  []byte
	at    int
	depth int
	held  int  // operands read since the last operator
	cut   bool // nested too deep, or an image without an end: the rest was not read
}

func pdfSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func pdfDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func (l *pdfLexer) next() (any, bool) {
	for l.at < len(l.data) {
		c := l.data[l.at]
		if c == '%' {
			for l.at < len(l.data) && l.data[l.at] != '\n' && l.data[l.at] != '\r' {
				l.at++
			}
		} else if !pdfSpace(c) {
			break
		} else {
			l.at++
		}
	}
	if l.at >= len(l.data) {
		return nil, false
	}
	if l.held++; l.held > pdfMaxOperands {
		panic(ErrExtractionLimit)
	}
	c := l.data[l.at]
	switch c {
	case '(':
		return l.literal(), true
	case '/':
		l.at++
		return pdfName(l.name()), true
	case '<':
		if l.at+1 < len(l.data) && l.data[l.at+1] == '<' {
			l.at += 2
			return l.dictionary(), true
		}
		l.at++
		return l.hex(), true
	case '>':
		if l.at+1 < len(l.data) && l.data[l.at+1] == '>' {
			l.at += 2
			return pdfOperator(">>"), true
		}
		l.at++
		return pdfOperator(">"), true
	case '[':
		l.at++
		return l.array(), true
	case ']', ')', '{', '}':
		l.at++
		return pdfOperator(string(c)), true
	}
	start := l.at
	for l.at < len(l.data) && !pdfSpace(l.data[l.at]) && !pdfDelimiter(l.data[l.at]) {
		l.at++
	}
	word := string(l.data[start:l.at])
	if c == '+' || c == '-' || c == '.' || c >= '0' && c <= '9' {
		if n, err := strconv.ParseFloat(word, 64); err == nil {
			return n, true
		}
	}
	return pdfOperator(word), true
}

func (l *pdfLexer) array() pdfArray {
	var out pdfArray
	if l.depth++; l.depth > pdfMaxNesting {
		l.at, l.cut = len(l.data), true
	}
	defer func() { l.depth-- }()
	for {
		v, ok := l.next()
		if !ok || v == pdfOperator("]") {
			return out
		}
		out = append(out, v)
	}
}

func (l *pdfLexer) dictionary() pdfDict {
	out := pdfDict{}
	if l.depth++; l.depth > pdfMaxNesting {
		l.at, l.cut = len(l.data), true
	}
	defer func() { l.depth-- }()
	for {
		k, ok := l.next()
		if !ok || k == pdfOperator(">>") {
			return out
		}
		key, named := k.(pdfName)
		if !named {
			continue
		}
		v, ok := l.next()
		if !ok || v == pdfOperator(">>") {
			return out
		}
		out[key] = v
	}
}

func (l *pdfLexer) name() string {
	var out []byte
	for l.at < len(l.data) && !pdfSpace(l.data[l.at]) && !pdfDelimiter(l.data[l.at]) {
		c := l.data[l.at]
		if c == '#' && l.at+2 < len(l.data) {
			if hi, lo := hexDigit(l.data[l.at+1]), hexDigit(l.data[l.at+2]); hi >= 0 && lo >= 0 {
				out = append(out, byte(hi<<4|lo))
				l.at += 3
				continue
			}
		}
		out = append(out, c)
		l.at++
	}
	return string(out)
}

func hexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func (l *pdfLexer) hex() pdfString {
	var out []byte
	high := -1
	for l.at < len(l.data) {
		c := l.data[l.at]
		l.at++
		if c == '>' {
			break
		}
		d := hexDigit(c)
		switch {
		case d < 0:
		case high < 0:
			high = d
		default:
			out = append(out, byte(high<<4|d))
			high = -1
		}
	}
	if high >= 0 {
		out = append(out, byte(high<<4))
	}
	return pdfString(out)
}

func (l *pdfLexer) literal() pdfString {
	var out []byte
	open := 1
	for l.at++; l.at < len(l.data); l.at++ {
		c := l.data[l.at]
		switch c {
		case '(':
			open++
		case ')':
			if open--; open == 0 {
				l.at++
				return pdfString(out)
			}
		case '\\':
			if l.at++; l.at >= len(l.data) {
				return pdfString(out)
			}
			c = l.data[l.at]
			switch c {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case '\r':
				if l.at+1 < len(l.data) && l.data[l.at+1] == '\n' {
					l.at++
				}
				continue
			case '\n':
				continue
			case '0', '1', '2', '3', '4', '5', '6', '7':
				n := 0
				for k := 0; k < 3 && l.at < len(l.data) && l.data[l.at] >= '0' && l.data[l.at] <= '7'; k++ {
					n = n<<3 | int(l.data[l.at]-'0')
					l.at++
				}
				l.at--
				c = byte(n)
			}
		}
		out = append(out, c)
	}
	return pdfString(out)
}

// operator returns the next operator and its operands, and false at the end.
func (l *pdfLexer) operator(args []any) (pdfOperator, []any, bool) {
	args, l.held = args[:0], 0
	for {
		v, ok := l.next()
		if !ok {
			return "", args, false
		}
		if op, is := v.(pdfOperator); is {
			return op, args, true
		}
		args = append(args, v)
	}
}

// skipInlineImage moves past the image that an ID operator starts, whose bytes are not PDF syntax.
func (l *pdfLexer) skipInlineImage() {
	for i := l.at + 1; i+1 < len(l.data); i++ {
		if l.data[i] == 'E' && l.data[i+1] == 'I' && pdfSpace(l.data[i-1]) && (i+2 >= len(l.data) || pdfSpace(l.data[i+2])) {
			l.at = i + 2
			return
		}
	}
	l.at, l.cut = len(l.data), true
}

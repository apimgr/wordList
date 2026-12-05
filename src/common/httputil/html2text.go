package httputil

import (
	"html"
	"strconv"
	"strings"
	"unicode"

	xhtml "golang.org/x/net/html"
)

// HTML2TextConverter converts rendered HTML into readable terminal text.
func HTML2TextConverter(source string, width int) string {
	if width < 20 {
		width = 80
	}
	doc, err := xhtml.Parse(strings.NewReader(source))
	if err != nil {
		return ensureTrailingNewline(stripTags(source))
	}
	var output strings.Builder
	convertNode(&output, doc, width, 0)
	return ensureTrailingNewline(strings.TrimSpace(output.String()))
}

func convertNode(output *strings.Builder, node *xhtml.Node, width, indent int) {
	switch node.Type {
	case xhtml.ElementNode:
		switch strings.ToLower(node.Data) {
		case "form", "input", "button", "script", "style", "svg", "noscript":
			return
		case "h1":
			text := strings.ToUpper(textContent(node))
			line := strings.Repeat("═", width)
			writeBreak(output, 2)
			output.WriteString(line + "\n" + centerText(text, width) + "\n" + line + "\n\n")
		case "h2":
			writeBreak(output, 2)
			output.WriteString("─── " + textContent(node) + " ───\n\n")
		case "h3":
			writeBreak(output, 1)
			output.WriteString("► " + textContent(node) + "\n\n")
		case "p":
			var paragraph strings.Builder
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				convertNode(&paragraph, child, width, indent)
			}
			text := strings.TrimSpace(paragraph.String())
			if text != "" {
				writeBreak(output, 2)
				output.WriteString(wordWrap(text, width-indent) + "\n\n")
			}
		case "ul":
			convertList(output, node, width, indent, false)
		case "ol":
			convertList(output, node, width, indent, true)
		case "li":
			output.WriteString(strings.Repeat(" ", indent) + "• " + strings.TrimSpace(textContent(node)) + "\n")
		case "a":
			text, href := strings.TrimSpace(textContent(node)), getAttr(node, "href")
			if text != "" {
				output.WriteString(text)
				if href != "" {
					output.WriteString(" [" + href + "]")
				}
			}
		case "strong", "b":
			output.WriteString("*" + textContent(node) + "*")
		case "em", "i":
			output.WriteString("_" + textContent(node) + "_")
		case "code":
			output.WriteString("`" + textContent(node) + "`")
		case "pre":
			writeBreak(output, 2)
			for _, line := range strings.Split(strings.TrimSuffix(textContent(node), "\n"), "\n") {
				output.WriteString("    " + line + "\n")
			}
			output.WriteByte('\n')
		case "table":
			convertTable(output, node, width)
		case "hr":
			writeBreak(output, 2)
			output.WriteString(strings.Repeat("─", width) + "\n\n")
		case "blockquote":
			writeBreak(output, 1)
			for _, line := range strings.Split(strings.TrimSpace(textContent(node)), "\n") {
				output.WriteString("│ " + line + "\n")
			}
			output.WriteByte('\n')
		case "br":
			output.WriteByte('\n')
		default:
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				convertNode(output, child, width, indent)
			}
		}
	case xhtml.TextNode:
		text := strings.Join(strings.Fields(html.UnescapeString(node.Data)), " ")
		if text != "" {
			if output.Len() > 0 {
				last := output.String()[output.Len()-1]
				if !unicode.IsSpace(rune(last)) {
					output.WriteByte(' ')
				}
			}
			output.WriteString(text)
		}
	default:
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			convertNode(output, child, width, indent)
		}
	}
}

func convertList(output *strings.Builder, list *xhtml.Node, width, indent int, ordered bool) {
	writeBreak(output, 1)
	listIndent := indent + 2
	index := 0
	for child := list.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != xhtml.ElementNode || strings.ToLower(child.Data) != "li" {
			continue
		}
		index++
		prefix := "• "
		if ordered {
			prefix = formatListNumber(index) + ". "
		}
		text := strings.TrimSpace(textContent(child))
		if text != "" {
			wrapped := wordWrap(text, width-listIndent-len(prefix))
			lines := strings.Split(wrapped, "\n")
			output.WriteString(strings.Repeat(" ", listIndent) + prefix + lines[0] + "\n")
			for _, line := range lines[1:] {
				output.WriteString(strings.Repeat(" ", listIndent+len(prefix)) + line + "\n")
			}
		}
	}
	writeBreak(output, 1)
}

func convertTable(output *strings.Builder, table *xhtml.Node, width int) {
	rows := make([][]string, 0)
	var collectRows func(*xhtml.Node)
	collectRows = func(node *xhtml.Node) {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && strings.EqualFold(child.Data, "tr") {
				row := make([]string, 0)
				for cell := child.FirstChild; cell != nil; cell = cell.NextSibling {
					if cell.Type == xhtml.ElementNode && (strings.EqualFold(cell.Data, "td") || strings.EqualFold(cell.Data, "th")) {
						row = append(row, strings.TrimSpace(textContent(cell)))
					}
				}
				if len(row) > 0 {
					rows = append(rows, row)
				}
			} else if child.Type == xhtml.ElementNode {
				collectRows(child)
			}
		}
	}
	collectRows(table)
	if len(rows) == 0 {
		return
	}
	columns := 0
	for _, row := range rows {
		if len(row) > columns {
			columns = len(row)
		}
	}
	widths := make([]int, columns)
	for _, row := range rows {
		for index, cell := range row {
			if length := len([]rune(cell)); length > widths[index] {
				widths[index] = length
			}
		}
	}
	for index := range widths {
		if widths[index] < 3 {
			widths[index] = 3
		}
	}
	writeBreak(output, 2)
	for rowIndex, row := range rows {
		output.WriteString("│")
		for column := 0; column < columns; column++ {
			cell := ""
			if column < len(row) {
				cell = row[column]
			}
			output.WriteString(" " + cell + strings.Repeat(" ", widths[column]-len([]rune(cell))+1) + "│")
		}
		output.WriteByte('\n')
		if rowIndex == 0 && len(rows) > 1 {
			output.WriteString("├")
			for column, cellWidth := range widths {
				output.WriteString(strings.Repeat("─", cellWidth+2))
				if column < len(widths)-1 {
					output.WriteString("┼")
				}
			}
			output.WriteString("┤\n")
		}
	}
	writeBreak(output, 1)
}

func textContent(node *xhtml.Node) string {
	var output strings.Builder
	var walk func(*xhtml.Node)
	walk = func(current *xhtml.Node) {
		if current.Type == xhtml.ElementNode {
			switch strings.ToLower(current.Data) {
			case "script", "style", "svg", "form", "input", "button":
				return
			}
		}
		if current.Type == xhtml.TextNode {
			output.WriteString(current.Data)
			output.WriteByte(' ')
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return strings.Join(strings.Fields(html.UnescapeString(output.String())), " ")
}

func getAttr(node *xhtml.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return strings.TrimSpace(attribute.Val)
		}
	}
	return ""
}

func wordWrap(text string, width int) string {
	if width < 1 {
		width = 80
	}
	words := strings.Fields(text)
	var output strings.Builder
	lineLength := 0
	for _, word := range words {
		wordLength := len([]rune(word))
		if lineLength > 0 && lineLength+1+wordLength > width {
			output.WriteByte('\n')
			lineLength = 0
		}
		if lineLength > 0 {
			output.WriteByte(' ')
			lineLength++
		}
		output.WriteString(word)
		lineLength += wordLength
	}
	return output.String()
}

func centerText(text string, width int) string {
	textWidth := len([]rune(text))
	if textWidth >= width {
		return text
	}
	left := (width - textWidth) / 2
	return strings.Repeat(" ", left) + text
}

func writeBreak(output *strings.Builder, lines int) {
	for index := 0; index < lines; index++ {
		if output.Len() == 0 || strings.HasSuffix(output.String(), "\n\n") {
			return
		}
		output.WriteByte('\n')
	}
}

func formatListNumber(value int) string {
	return strconv.Itoa(value)
}

func stripTags(source string) string {
	var output strings.Builder
	inTag := false
	for _, char := range source {
		switch char {
		case '<':
			inTag = true
		case '>':
			inTag = false
			output.WriteByte(' ')
		default:
			if !inTag {
				output.WriteRune(char)
			}
		}
	}
	return strings.Join(strings.Fields(html.UnescapeString(output.String())), " ")
}

func ensureTrailingNewline(text string) string {
	return strings.TrimSpace(text) + "\n"
}

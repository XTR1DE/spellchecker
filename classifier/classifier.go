package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"
)

var (
	urlRegexp   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$`)
	emailRegexp = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	fileRegexp  = regexp.MustCompile(
		`^[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*\.` +
			`(?:py|sh|bash|zsh|fish|go|js|mjs|cjs|ts|tsx|jsx|` +
			`java|c|h|cc|cpp|cxx|hpp|cs|rs|php|rb|kt|kts|swift|sql|` +
			`html|htm|css|scss|sass|vue|svelte|json|yaml|yml|toml|` +
			`ini|cfg|conf|config|service|txt|md|log|csv|xml|` +
			`pem|crt|key|pdf|doc|docx|xls|xlsx|zip|tar|gz|7z|` +
			`exe|dll|so|bin)$`,
	)

	// CHANGED:
	// Здесь больше нет общего "word(" / "word.method(".
	//
	// Они были слишком широкими как generic candidate:
	// malloc(...), preg_match(...), foo(...), version(...)
	// и т.д.
	//
	// Конкретные language anchors всё равно проверяются
	// отдельно в isSyntaxCandidate().
	syntaxCandidateRegexp = regexp.MustCompile(
		`(?:` +
			`[A-Za-z_$][A-Za-z0-9_$]*\s*(?:=|\+=|-=|\*=|/=|:=)` +
			`|^\s*(?:if|elif|for|while|switch|try|catch|return|throw)\b` +
			`|^\s*(?:const|let|var|def|class|func|fn|function|public|private|protected)\b` +
			`|^\s*#\s*(?:include|define|if|ifdef|ifndef|elif|else|endif)\b` +
			`|^\s*<[/A-Za-z]` +
			`)`,
	)

	cveRegexp      = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	ghsaRegexp     = regexp.MustCompile(`^GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$`)
	hashAlgoRegexp = regexp.MustCompile(`^SHA-(?:1|224|256|384|512)$`)
	hashRegexp     = regexp.MustCompile(
		`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})$`,
	)
	ipRegexp          = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)
	numberRegexp      = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
	versionRegexp     = regexp.MustCompile(`^\d+(?:\.\d+)+$`)
	httpVersionRegexp = regexp.MustCompile(`^(?:HTTP|HTTPS)/\d+(?:\.\d+)+$`)
	protocolRegexp    = regexp.MustCompile(`^(https?|ftp|ssh|tcp|udp|smtp|dns)$`)

	timeRegexp = regexp.MustCompile(
		`^\d{1,2}:\d{2}(?:am|pm)?$`,
	)

	dateTimeRegexp = regexp.MustCompile(
		`^[A-Z][a-z]+ \d{1,2}, \d{4}, \d{1,2}:\d{2}(?:am|pm)?(?: [A-Z]{2,5})?$`,
	)

	hostPortRegexp = regexp.MustCompile(
		`^[A-Za-z0-9._-]+:\d+$`,
	)

	// Этап 6A, уровень 1: безопасный inline detection только для сильных
	// имён вида write_test(), decode_complete(),
	// PyEnvCfg.write(), repo.index.diff(...), func.func(),
	// jwt.decode(...). Старый общий word( detector не возвращаем:
	// он задевал прозу вида something(.
	// Уровень 2 (слабое имя + сильный сигнал внутри скобок) здесь
	// НЕ реализуем: type("/var") должен остаться прозой, а
	// startswith("/var/www/static/") пока не является обязательным
	// положительным тестом. Поэтому якорь требует сильное имя:
	// либо qualified obj.method (цепочка через точку), либо
	// bare snake_case с underscore. Голое type( / startswith(
	// под него не подпадают.
	inlineStrongCallRegexp = regexp.MustCompile(
		`(?:[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+|[A-Za-z_][A-Za-z0-9_]*_[A-Za-z0-9_]+)\s*\(`,
	)

	// Короткие statements: только явный синтаксис вида
	// if (...) { ... } / return ...; / throw ...; .
	// Отдельное something(...) сильным не становится, содержимое
	// аргументов не анализируем.
	ifBlockStartRegexp = regexp.MustCompile(
		`(?m)^[ \t]*if[ \t]*\(`,
	)

	backtickRegexp = regexp.MustCompile(
		"(?s)`[^`]*`",
	)

	htmlCodeRegexp = regexp.MustCompile(
		`(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)\s*>`,
	)
	phpBlockRegexp = regexp.MustCompile(
		`(?s)<\?(?:php|=).*?\?>`,
	)
)

type Request struct {
	Text string `json:"text"`
}

type Token struct {
	Start   int    `json:"start"`
	End     int    `json:"end"`
	Type    string `json:"type"`
	Text    string `json:"text"`
	Changed bool   `json:"changed"`
}

var (
	lastTokens   []Token
	lastTokensMu sync.RWMutex
)

type CodeRange struct {
	Start int
	End   int
	Type  string
}

var (
	jsonLanguage = grammars.JsonLanguage()
	jsLanguage   = grammars.JavascriptLanguage()

	jsonParser = gotreesitter.NewParser(jsonLanguage)
	jsParser   = gotreesitter.NewParser(jsLanguage)

	// DIAG-only: суммарное время gotreesitter Parse внутри parseStructuredCode.
	parseDiagTotal       time.Duration
	parseDiagCalls       int
	parseDiagByLang      = map[string]time.Duration{}
	parseDiagCallsByLang = map[string]int{}
	// DIAG-only: статистика проб по языкам: calls/ok/miss.
	parseDiagSpecCalls = map[string]int{}
	parseDiagSpecOK    = map[string]int{}
	// DIAG-only: какой anchor сработал для строки (первый совпавший).
	// Ключ "Lang/anchor". Считаем только когда anchor matched.
	parseDiagAnchorHits = map[string]int{}
	// DIAG-only: по какому anchor строка ушла в Parse (тот же ключ).
	parseDiagAnchorParse = map[string]int{}
	// DIAG-only: по какому anchor Parse дал OK (тот же ключ).
	parseDiagAnchorOK = map[string]int{}
	parseDiagBytes    int64
	parseDiagWin1     int
	parseDiagWin2     int
	parseDiagFull     int
	// DIAG-only: разделение Parse vs обход дерева.
	parseDiagParse time.Duration
	parseDiagWalk  time.Duration

	// OPT: переиспользуемые Tree-sitter парсеры по языкам.
	// gotreesitter.Parser не потокобезопасен, но tokenize() работает
	// в одном потоке HTTP-хендлера за раз на вызов — храним по одному
	// парсеру на язык и переиспользуем между окнами/строками.
	structuredParsers = map[string]*gotreesitter.Parser{}

	// OPT: отрицательный кэш parseStructuredCode по (spec,start).
	// Повторный разбор той же строки тем же языком детерминирован:
	// miss останется miss. Кэш живёт только внутри одного tokenize()
	// (сбрасывается в findStructuredCodeRanges), семантика не меняется.
	structuredMissCache = map[structuredMissKey]struct{}{}

	bashAssignRegexp = regexp.MustCompile(`(?:^|\s)[A-Za-z_][A-Za-z0-9_]*=`)
	bashOptionRegexp = regexp.MustCompile(`(?:^|\s)--?[A-Za-z0-9]`)
)

type structuredMissKey struct {
	spec  string
	start int
}

func structuredParser(spec codeLanguageSpec) *gotreesitter.Parser {
	if p, ok := structuredParsers[spec.Name]; ok {
		return p
	}
	p := gotreesitter.NewParser(spec.Language)
	structuredParsers[spec.Name] = p
	return p
}

/*
LEXICAL TEXT PROCESSING

Go делит исходный текст на предложения и последовательно отправляет
каждое предложение в Python как {"text":"..."}. Python возвращает
обработанное предложение целиком. Сопоставления слов и диапазонов нет.
CODE-фрагменты сохраняются без изменений.
*/

const lexicalURL = "http://127.0.0.1:8091/check"

var lexicalClient = &http.Client{Timeout: 60 * time.Second}

type textRequest struct {
	Text string `json:"text"`
}

func enrichText(text string, tokens []Token) string {
	runes := []rune(text)
	var out strings.Builder
	segmentStart := 0
	tokenIndex := 0

	processRange := func(end int) {
		if end < segmentStart {
			return
		}
		original := string(runes[segmentStart:end])
		trimmed := strings.TrimSpace(original)
		if trimmed == "" {
			out.WriteString(original)
			return
		}

		left := len(original) - len(strings.TrimLeftFunc(original, unicode.IsSpace))
		rightTrimmed := strings.TrimRightFunc(original, unicode.IsSpace)
		right := len(original) - len(rightTrimmed)
		// left/right считаются в байтах; срезы ниже также байтовые.
		prefix := original[:left]
		suffix := original[len(original)-right:]
		processed := processSentence(trimmed, lexicalURL, "LEXICAL")
		out.WriteString(prefix)
		out.WriteString(processed)
		out.WriteString(suffix)
	}

	for i := 0; i < len(runes); i++ {
		if tokenIndex < len(tokens) && i == tokens[tokenIndex].Start {
			token := tokens[tokenIndex]
			if token.Type == "CODE" {
				processRange(i)
				out.WriteString(string(runes[token.Start:token.End]))
				segmentStart = token.End
			}
			// Не проверяем пунктуацию внутри любого распознанного токена.
			i = token.End - 1
			tokenIndex++
			continue
		}

		if runes[i] == '.' || runes[i] == '!' || runes[i] == '?' {
			end := i + 1
			for end < len(runes) && runes[end] == '.' {
				end++
			}
			for end < len(runes) {
				switch runes[end] {
				case '"', '\'', '»', ')', ']', '}':
					end++
				default:
					goto boundaryDone
				}
			}
		boundaryDone:
			processRange(end)
			segmentStart = end
			i = end - 1
		}
	}

	processRange(len(runes))
	return out.String()
}

func processSentence(sentence, url, service string) string {
	payload, err := json.Marshal(textRequest{Text: sentence})
	if err != nil {
		log.Printf("[%s] marshal sentence: %v", service, err)
		return sentence
	}

	log.Printf("[%s] -> POST %s text=%q", service, url, sentence)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(payload)))
	if err != nil {
		log.Printf("[%s] build request: %v", service, err)
		return sentence
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := lexicalClient.Do(req)
	if err != nil {
		log.Printf("[%s] post %s: %v", service, url, err)
		return sentence
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		log.Printf("[%s] status=%d body=%q", service, resp.StatusCode, string(body))
		return sentence
	}

	var result textRequest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&result); err != nil {
		log.Printf("[%s] decode response: %v", service, err)
		return sentence
	}
	log.Printf("[%s] <- text=%q", service, result.Text)
	return result.Text
}

var tokenRegexp = regexp.MustCompile(
	`(?s)(?:` +

		"`[^`]*`" + `|` + // CODE в backticks

		`-----BEGIN [^-]+-----.*?-----END [^-]+-----` + `|` + // PEM

		`[A-Z][a-z]+ \d{1,2}, \d{4}, \d{1,2}:\d{2}(?:am|pm)?(?: [A-Z]{2,5})?` + `|` + // March 24, 2026, 11:30am UTC

		`\d{1,2}:\d{2}(?:am|pm)?` + `|` + // 1:36pm / 15:30

		`(?:HTTP|HTTPS)/\d+(?:\.\d+)+` + `|` + // HTTP/1.1

		`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+` + `|` + // URL

		`[^\s@]+@[^\s@]+\.[^\s@]+` + `|` + // EMAIL

		`CVE-\d{4}-\d{4,}` + `|` +

		`GHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}` + `|` +

		`SHA-(?:1|224|256|384|512)` + `|` +

		`[0-9a-fA-F]{128}|[0-9a-fA-F]{96}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32}` + `|` +

		`(?:\d{1,3}\.){3}\d{1,3}` + `|` +

		`[A-Za-z0-9._-]+:\d+` + `|` +

		`\d+(?:\.\d+)+` + `|` + // VERSION

		`[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)+` + `|` + // RELATIVE PATH
		`/[^\s]+` + `|` +

		`[A-Za-z0-9][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*\.(?:py|sh|bash|zsh|fish|go|js|mjs|cjs|ts|tsx|jsx|` +
		`java|c|h|cc|cpp|cxx|hpp|cs|rs|php|rb|kt|kts|swift|sql|` +
		`html|htm|css|scss|sass|vue|svelte|json|yaml|yml|toml|` +
		`ini|cfg|conf|config|service|txt|md|log|csv|xml|` +
		`pem|crt|key|pdf|doc|docx|xls|xlsx|zip|tar|gz|7z|` +
		`exe|dll|so|bin)` + `|` +

		`\d+(?:\.\d+)?` + `|` + // NUMBER

		`[\p{L}]+(?:[-'][\p{L}]+)*` + `|` + // WORD

		`_+|[$@][\p{L}\p{N}_-]+` + // UNKNOWN-ish identifiers
		`)`,
)

// DIAG-only: временный прогон "маленький vs большой текст".
// Запуск: go run classifier.go -diag (читает static/example.txt).
// -stress добавляет кейс x20 для проверки масштабирования.
// Алгоритмы не меняет: только вызывает tokenize() и печатает [DIAG].
// Для контроля семантики iter=0 каждого golden-кейса сверяется
// с файлом diag_golden_<case>.json (первый прогон его создаёт).
var diagFlag = flag.Bool("diag", false, "run local tokenize diagnosis")
var stressFlag = flag.Bool("stress", false, "include x20 stress case in -diag")

func main() {
	flag.Parse()
	if *diagFlag {
		runDiag()
		return
	}
	http.HandleFunc("/tokenize", tokenizeHandler)
	http.HandleFunc("/tokens", tokensHandler)

	println("server started on 8090")

	http.ListenAndServe(":8090", nil)
}

func runDiag() {
	// DIAG-only: пишем в файл напрямую в UTF-8, чтобы не зависеть
	// от PowerShell-редиректа (он даёт UTF-16 и ломает чтение лога).
	f, err := os.Create("diag_utf8.log")
	if err != nil {
		log.Fatalf("[DIAG] create diag_utf8.log: %v", err)
	}
	defer f.Close()
	log.SetOutput(io.MultiWriter(os.Stderr, f))

	diagParseCost()

	baseBytes, err := os.ReadFile("static/example.txt")
	if err != nil {
		log.Fatalf("[DIAG] read static/example.txt: %v", err)
	}
	base := string(baseBytes)

	smallText := "Hello world, this is a tiny prose probe with TCP/IP and version:2."
	bigText := base
	cases := []struct {
		name string
		text string
	}{
		{"small", smallText},
		{"big", bigText},
	}
	if *stressFlag {
		stress := base
		for len(stress) < len(base)*20 {
			stress += "\n" + base
		}
		cases = append(cases, struct {
			name string
			text string
		}{"stress20", stress})
	}

	for _, tc := range cases {
		log.Printf("[DIAG] === case=%s bytes=%d runes=%d ===", tc.name, len(tc.text), len([]rune(tc.text)))
		for iter := 0; iter < 3; iter++ {
			t0 := time.Now()
			toks := tokenize(tc.text)
			log.Printf("[DIAG] case=%s iter=%d wall=%v tokens=%d", tc.name, iter, time.Since(t0), len(toks))
			if iter == 0 {
				checkGolden(tc.name, toks)
			}
		}
	}
}

// DIAG-only: синтетика цены Parse: один и тот же JS-фрагмент
// парсим 1/5/20KB чтобы отделить fixed-cost вызова от O(n).
func diagParseCost() {
	js := codeLanguageSpecs[2]
	snip := "const x = 1;\n"
	for _, kb := range []int{1, 5, 20} {
		src := strings.Repeat(snip, kb*85)
		p := structuredParser(js)
		t0 := time.Now()
		tree, err := p.Parse([]byte(src))
		d := time.Since(t0)
		if err == nil && tree != nil {
			tree.Release()
		}
		log.Printf("[DIAG] parsecost lang=JavaScript bytes=%d wall=%v", len(src), d)
	}
}

// DIAG-only: golden-контроль семантики tokenize().
// Первый прогон создаёт diag_golden_<case>.json, следующие сверяют.
// Сравнение строгое: Start/End/Type/Text по порядку.
func checkGolden(caseName string, toks []Token) {
	path := "diag_golden_" + caseName + ".json"
	data, err := json.Marshal(toks)
	if err != nil {
		log.Printf("[DIAG] golden case=%s marshal err=%v", caseName, err)
		return
	}
	old, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if err := os.WriteFile(path, data, 0644); err != nil {
				log.Printf("[DIAG] golden case=%s write err=%v", caseName, err)
				return
			}
			log.Printf("[DIAG] golden case=%s created tokens=%d", caseName, len(toks))
			return
		}
		log.Printf("[DIAG] golden case=%s read err=%v", caseName, err)
		return
	}
	if !bytes.Equal(old, data) {
		var prev []Token
		if jerr := json.Unmarshal(old, &prev); jerr == nil {
			n := len(prev)
			if len(toks) < n {
				n = len(toks)
			}
			diff := 0
			for i := 0; i < n; i++ {
				a, b := prev[i], toks[i]
				if a.Start != b.Start || a.End != b.End || a.Type != b.Type || a.Text != b.Text {
					if diff < 5 {
						log.Printf("[DIAG] golden case=%s MISMATCH i=%d prev=%+v got=%+v", caseName, i, a, b)
					}
					diff++
				}
			}
			log.Printf("[DIAG] golden case=%s MISMATCH prevTokens=%d gotTokens=%d diffTokens=%d", caseName, len(prev), len(toks), diff)
			return
		}
		log.Printf("[DIAG] golden case=%s MISMATCH prevBytes=%d gotBytes=%d (unmarshal failed)", caseName, len(old), len(data))
		return
	}
	log.Printf("[DIAG] golden case=%s OK tokens=%d", caseName, len(toks))
}

// markChangedTokens сопоставляет исходные и итоговые токены по порядку.
// Точное совпадение получает приоритет; пропуски не сдвигают сопоставление
// всех последующих слов. changed=true ставится изменённым и новым токенам.
func markChangedTokens(original, processed []Token) {
	n, m := len(original), len(processed)
	dp := make([][]float64, n+1)
	back := make([][]byte, n+1)
	for i := range dp {
		dp[i] = make([]float64, m+1)
		back[i] = make([]byte, m+1)
	}
	const gap = -1.0
	for i := 1; i <= n; i++ {
		dp[i][0] = float64(i) * gap
		back[i][0] = 'U'
	}
	for j := 1; j <= m; j++ {
		dp[0][j] = float64(j) * gap
		back[0][j] = 'L'
	}
	for i := 1; i <= n; i++ {
		for j := 1; j <= m; j++ {
			score := tokenMatchScore(original[i-1].Text, processed[j-1].Text)
			diag, up, left := dp[i-1][j-1]+score, dp[i-1][j]+gap, dp[i][j-1]+gap
			if diag >= up && diag >= left {
				dp[i][j], back[i][j] = diag, 'D'
			} else if up >= left {
				dp[i][j], back[i][j] = up, 'U'
			} else {
				dp[i][j], back[i][j] = left, 'L'
			}
		}
	}
	for j := range processed {
		processed[j].Changed = true
	}
	i, j := n, m
	for i > 0 || j > 0 {
		switch back[i][j] {
		case 'D':
			processed[j-1].Changed = !strings.EqualFold(original[i-1].Text, processed[j-1].Text) || original[i-1].Type != processed[j-1].Type
			i--
			j--
		case 'U':
			i--
		case 'L':
			j--
		default:
			return
		}
	}
}

func tokenMatchScore(a, b string) float64 {
	if strings.EqualFold(a, b) {
		return 3
	}
	if a == "" || b == "" {
		return -1
	}
	// Похожее написание рассматривается как замена; далёкие слова
	// выгоднее пропустить и сопоставить следующие точные токены.
	distance := runeLevenshtein([]rune(strings.ToLower(a)), []rune(strings.ToLower(b)))
	maxLen := len([]rune(a))
	if l := len([]rune(b)); l > maxLen {
		maxLen = l
	}
	similarity := 1 - float64(distance)/float64(maxLen)
	return similarity*2 - 1
}

func runeLevenshtein(a, b []rune) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i, ra := range a {
		cur := make([]int, len(b)+1)
		cur[0] = i + 1
		for j, rb := range b {
			cost := 0
			if ra != rb {
				cost = 1
			}
			cur[j+1] = minInt(prev[j+1]+1, cur[j]+1, prev[j]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func minInt(values ...int) int {
	m := values[0]
	for _, v := range values[1:] {
		if v < m {
			m = v
		}
	}
	return m
}

func tokenizeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var request Request

	err := json.NewDecoder(r.Body).Decode(&request)
	if err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	start := time.Now()

	tokens := tokenize(request.Text)
	log.Printf("[TIME] tokenize: %v", time.Since(start))

	start = time.Now()

	processedText := enrichText(request.Text, tokens)
	log.Printf("[TIME] lexical/enrich: %v", time.Since(start))

	// Повторно токенизируем уже обработанный текст: диапазоны start/end
	// относятся к строке, которую UI будет отображать.
	start = time.Now()
	processedTokens := tokenize(processedText)
	markChangedTokens(tokens, processedTokens)
	log.Printf("[TIME] retokenize processed text: %v", time.Since(start))

	lastTokensMu.Lock()
	lastTokens = processedTokens
	lastTokensMu.Unlock()

	start = time.Now()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	err = json.NewEncoder(w).Encode(textRequest{Text: processedText})
	if err != nil {
		log.Printf("[ERROR] encode response: %v", err)
	}
	fmt.Printf("[TIME] response: %v\n", time.Since(start))
}

func tokensHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	lastTokensMu.RLock()
	defer lastTokensMu.RUnlock()
	tokens := lastTokens
	if tokens == nil {
		tokens = []Token{}
	}
	json.NewEncoder(w).Encode(tokens)
}

func tokenize(text string) []Token {
	tTotal := time.Now()
	t0 := time.Now()
	protected := findCodeRanges(text)
	dFindCode := time.Since(t0)

	t0 = time.Now()
	matches := tokenRegexp.FindAllStringIndex(text, -1)
	dTokenRegexp := time.Since(t0)

	t0 = time.Now()
	runeIdx := buildRuneIndex(text)
	dRuneIdx := time.Since(t0)

	var dInside, dRunePos, dClassify time.Duration

	tokens := make([]Token, 0, len(matches))

	t0 = time.Now()
	for _, match := range matches {
		startByte := match[0]
		endByte := match[1]

		tI := time.Now()
		inside := isInsideCodeRange(startByte, endByte, protected)
		dInside += time.Since(tI)
		if inside {
			continue
		}

		value := text[startByte:endByte]

		tR := time.Now()
		rs := runeIdx[startByte]
		re := runeIdx[endByte]
		dRunePos += time.Since(tR)

		tC := time.Now()
		typ := classifyToken(value)
		dClassify += time.Since(tC)

		tokens = append(tokens, Token{
			Start: rs,
			End:   re,
			Type:  typ,
			Text:  value,
		})
	}
	dLoop := time.Since(t0)

	t0 = time.Now()
	for _, r := range protected {
		tokens = append(tokens, Token{
			Start: runeIdx[r.Start],
			End:   runeIdx[r.End],
			Type:  r.Type,
			Text:  text[r.Start:r.End],
		})
	}
	dProtectedAppend := time.Since(t0)

	t0 = time.Now()
	sort.Slice(tokens, func(i, j int) bool {
		return tokens[i].Start < tokens[j].Start
	})
	dSort := time.Since(t0)

	log.Printf("[DIAG] tokenize total=%v findCodeRanges=%v tokenRegexp(FindAll)=%v runeIdx=%v loopTotal=%v {inside=%v runeLookup=%v classify=%v} protectedAppend=%v sort=%v matches=%d protected=%d tokens=%d textBytes=%d",
		time.Since(tTotal), dFindCode, dTokenRegexp, dRuneIdx, dLoop, dInside, dRunePos, dClassify, dProtectedAppend, dSort, len(matches), len(protected), len(tokens), len(text))

	return tokens
}

func classifyToken(token string) string {
	if isCode(token) {
		return "CODE"
	}

	if isPEM(token) {
		return "PEM"
	}

	if isDateTime(token) {
		return "DATETIME"
	}

	if isTime(token) {
		return "TIME"
	}

	if isHTTPVersion(token) {
		return "HTTP_VERSION"
	}

	if isURL(token) {
		return "URL"
	}

	if isEmail(token) {
		return "EMAIL"
	}

	if isCVE(token) {
		return "CVE"
	}

	if isGHSA(token) {
		return "GHSA"
	}

	if isHashAlgo(token) {
		return "HASH_ALGO"
	}

	if isHash(token) {
		return "HASH"
	}

	if isIP(token) {
		return "IP"
	}

	if isHostPort(token) {
		return "HOST_PORT"
	}

	if isVersion(token) {
		return "VERSION"
	}

	if isPath(token) {
		return "PATH"
	}

	if isFile(token) {
		return "FILE"
	}

	if isProtocol(token) {
		return "PROTOCOL"
	}

	if isNumber(token) {
		return "NUMBER"
	}

	if isWord(token) {
		return "WORD"
	}

	return "UNKNOWN"
}

func isTime(s string) bool {
	return timeRegexp.MatchString(strings.ToLower(s))
}

func isDateTime(s string) bool {
	return dateTimeRegexp.MatchString(s)
}

func isPEM(s string) bool {
	return strings.HasPrefix(s, "-----BEGIN ") &&
		strings.Contains(s, "-----END ")
}

func isURL(s string) bool {
	return urlRegexp.MatchString(s)
}

func isFile(s string) bool {
	return fileRegexp.MatchString(s)
}

func isEmail(s string) bool {
	return emailRegexp.MatchString(s)
}

func isCVE(s string) bool {
	return cveRegexp.MatchString(s)
}

func isGHSA(s string) bool {
	return ghsaRegexp.MatchString(s)
}

func isHashAlgo(s string) bool {
	return hashAlgoRegexp.MatchString(s)
}

func isHash(s string) bool {
	return hashRegexp.MatchString(s)
}

func isHTTPVersion(s string) bool {
	return httpVersionRegexp.MatchString(s)
}

func isVersion(s string) bool {
	return versionRegexp.MatchString(s)
}

func isHostPort(s string) bool {
	if !hostPortRegexp.MatchString(s) {
		return false
	}

	// version:2, step:1 — это "ключ:номер" в прозе, а не host:port.
	// Реальные порты (8080, 443, 6379, 5432, 3000) — 2-5 цифр,
	// односимвольный порт почти наверняка нумерация в тексте.
	// Точку в хосте НЕ требуем: localhost:8080, redis:6379,
	// db:5432, server:443 должны остаться HOST_PORT.
	_, port, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}

	return len(port) >= 2 && len(port) <= 5
}

func isIP(s string) bool {
	if !ipRegexp.MatchString(s) {
		return false
	}

	parts := strings.Split(s, ".")

	for _, part := range parts {
		n, err := strconv.Atoi(part)

		if err != nil || n > 255 {
			return false
		}
	}

	return true
}

func isNumber(s string) bool {
	return numberRegexp.MatchString(s)
}

func isProtocol(s string) bool {
	return protocolRegexp.MatchString(strings.ToLower(s))
}

func isPath(s string) bool {
	if strings.HasPrefix(s, "/") {
		return !strings.HasPrefix(s, "//")
	}

	if !strings.Contains(s, "/") ||
		strings.Contains(s, "://") {
		return false
	}

	// TCP/IP, I/O, and/or, input/output — слово/слово в прозе,
	// а не относительный путь. Отсекаем только узкий denylist
	// частых английских связок, чтобы не потерять реальные
	// пути вида src/main, docs/readme, foo/bar.
	if isProseSlashWord(s) {
		return false
	}

	return true
}

// isProseSlashWord возвращает true только для известных
// прозаических связок вида слово/слово. Остальное (src/main,
// docs/readme, api/v1) по-прежнему считается PATH —
// консервативно в пользу recall путей.
func isProseSlashWord(s string) bool {
	switch strings.ToLower(s) {
	case
		"tcp/ip",
		"input/output",
		"i/o",
		"and/or",
		"on/off",
		"yes/no",
		"true/false":
		return true
	}

	return false
}

func isCode(s string) bool {
	return strings.HasPrefix(s, "`") &&
		strings.HasSuffix(s, "`")
}

func isWord(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) || r == '-' || r == '\'' {
			continue
		}

		return false
	}

	return true
}

func runePosition(text string, bytePosition int) int {
	return len([]rune(text[:bytePosition]))
}

// buildRuneIndex строит таблицу byteOffset -> runeIndex за один проход.
// runeIndex[i] = число рун в text[:i]. Длина len(text)+1, индекс валиден
// для любого среза [0..len(text)]. Не меняет семантику: значение
// совпадает с len([]rune(text[:pos])) для любого pos.
func buildRuneIndex(text string) []int {
	idx := make([]int, len(text)+1)
	runes := 0
	for i := 0; i < len(text); {
		idx[i] = runes
		// UTF-8 decode вручную: находим ширину руны по первому байту.
		c := text[i]
		w := 1
		switch {
		case c < 0x80:
			w = 1
		case c>>5 == 0x6:
			w = 2
		case c>>4 == 0xE:
			w = 3
		case c>>3 == 0x1E:
			w = 4
		default:
			w = 1
		}
		if i+w > len(text) {
			w = len(text) - i
		}
		// Заполняем промежуточные байты тем же значением: runePosition
		// вызывается только на границах токенов/диапазонов (валидный UTF-8),
		// но таблица остаётся корректной для любого pos.
		for j := 1; j < w; j++ {
			idx[i+j] = runes
		}
		i += w
		runes++
	}
	idx[len(text)] = runes
	return idx
}

/*
findCodeRanges

CODE теперь определяется так:

 1. явные конструкции:
    ```...```
    `...`
    JSON
    <script>/<style>

2. ищем только вероятное НАЧАЛО кодовой конструкции;
3. отдаём остаток текста Tree-sitter;
4. Tree-sitter возвращает AST-узел с реальными границами;
5. вручную balance / ";" / "}" больше не вычисляем.

Если код в отчёте обрезан через отдельную строку "...",
эта строка используется как явная граница фрагмента.
*/
func debugPreview(s string) string {
	s = strings.TrimSpace(s)

	runes := []rune(s)

	if len(runes) > 250 {
		return string(runes[:250]) + "..."
	}

	return s
}

func findCodeRanges(text string) []CodeRange {
	tTotal := time.Now()
	var dFenced, dBacktick, dJSON, dHTML, dPHP, dInline, dIf, dStructured, dGroup, dMerge time.Duration

	// Явные конструкции защищаются независимо от количества строк.
	var explicit []CodeRange

	t0 := time.Now()
	explicit = append(explicit, findFencedCodeRanges(text)...)
	dFenced = time.Since(t0)

	t0 = time.Now()
	explicit = append(explicit, findBacktickRanges(text)...)
	dBacktick = time.Since(t0)

	t0 = time.Now()
	explicit = append(explicit, findJSONRanges(text)...)
	dJSON = time.Since(t0)

	t0 = time.Now()
	explicit = append(explicit, findHTMLRanges(text)...)
	dHTML = time.Since(t0)

	t0 = time.Now()
	explicit = append(explicit, findPHPBlockRanges(text)...)
	dPHP = time.Since(t0)

	// Regex-кандидаты сами по себе не создают protected range.
	var candidates []CodeRange

	t0 = time.Now()
	candidates = append(
		candidates,
		findInlineStrongCallRanges(text, explicit)...,
	)
	dInline = time.Since(t0)

	t0 = time.Now()
	candidates = append(
		candidates,
		findIfBlockRanges(text, explicit)...,
	)
	dIf = time.Since(t0)

	// Tree-sitter:
	// многострочные AST-конструкции сохраняются целиком;
	// однострочные AST-результаты участвуют в группировке.
	t0 = time.Now()

	structured := findStructuredCodeRanges(
		text,
		append(
			append([]CodeRange{}, explicit...),
			candidates...,
		),
	)

	for _, r := range structured {
		if r.Start >= 0 &&
			r.End <= len(text) &&
			strings.ContainsAny(text[r.Start:r.End], "\r\n") {

			explicit = append(explicit, r)
		} else {
			candidates = append(candidates, r)
		}
	}

	dStructured = time.Since(t0)

	// Защищаем только группы из нескольких последовательных
	// подтверждённых однострочных кандидатов.
	t0 = time.Now()
	grouped := groupCodeCandidates(text, candidates)
	dGroup = time.Since(t0)

	// Объединяем уже подтверждённые диапазоны.
	t0 = time.Now()
	out := mergeCodeRanges(
		text,
		append(explicit, grouped...),
	)
	dMerge = time.Since(t0)

	log.Printf(
		"[DIAG] findCodeRanges total=%v fenced=%v backtick=%v json=%v html=%v php=%v inlineStrong=%v ifBlock=%v structured=%v group=%v merge=%v candidates=%d explicit=%d outRanges=%d textBytes=%d",
		time.Since(tTotal),
		dFenced,
		dBacktick,
		dJSON,
		dHTML,
		dPHP,
		dInline,
		dIf,
		dStructured,
		dGroup,
		dMerge,
		len(candidates),
		len(explicit),
		len(out),
		len(text),
	)

	return out
}

// groupCodeCandidates защищает только группы из двух и более
// соседних непустых строк.
//
// Кандидат учитывается, только если весь текст вне его диапазона
// на строке состоит из пробелов или комментариев.
//
// Поэтому предложение:
//
//	Вызов calculate() вернёт результат.
//
// не становится защищённым диапазоном.
//
// Один многострочный кандидат не может сам подтвердить себя:
// многострочные AST-конструкции сохраняются отдельно в findCodeRanges.
func groupCodeCandidates(
	text string,
	candidates []CodeRange,
) []CodeRange {
	if len(candidates) == 0 || text == "" {
		return nil
	}

	lines := strings.SplitAfter(text, "\n")

	starts := make([]int, len(lines))

	for i := 1; i < len(lines); i++ {
		starts[i] = starts[i-1] + len(lines[i-1])
	}

	lineCandidates := make(map[int][]CodeRange)

	for _, candidate := range candidates {
		if candidate.Start < 0 ||
			candidate.End <= candidate.Start ||
			candidate.End > len(text) {

			continue
		}

		first := sort.Search(
			len(starts),
			func(i int) bool {
				return starts[i]+len(lines[i]) > candidate.Start
			},
		)

		last := sort.Search(
			len(starts),
			func(i int) bool {
				return starts[i]+len(lines[i]) >= candidate.End
			},
		)

		if first >= len(lines) {
			continue
		}

		if last >= len(lines) {
			last = len(lines) - 1
		}

		// Один многострочный кандидат не должен сам себя
		// подтверждать. Каждый кандидат относится к одной строке.
		if first != last {
			continue
		}

		lineNo := first
		lineStart := starts[lineNo]
		lineEnd := lineStart + len(lines[lineNo])

		partStart := candidate.Start
		if partStart < lineStart {
			partStart = lineStart
		}

		partEnd := candidate.End
		if partEnd > lineEnd {
			partEnd = lineEnd
		}

		if partEnd <= partStart {
			continue
		}

		prefix := text[lineStart:partStart]
		suffix := text[partEnd:lineEnd]

		// Если рядом с кандидатом есть обычный текст,
		// строка не считается самостоятельной строкой кода.
		if !onlyWhitespaceOrComments(prefix) ||
			!onlyWhitespaceOrComments(suffix) {

			continue
		}

		lineCandidates[lineNo] = append(
			lineCandidates[lineNo],
			candidate,
		)
	}

	lineNumbers := make([]int, 0, len(lineCandidates))

	for n := range lineCandidates {
		lineNumbers = append(lineNumbers, n)
	}

	sort.Ints(lineNumbers)

	var result []CodeRange

	for i := 0; i < len(lineNumbers); {
		j := i + 1

		// Группа продолжается только на следующей строке.
		// Пустая строка создаёт разрыв и завершает группу.
		for j < len(lineNumbers) &&
			lineNumbers[j] == lineNumbers[j-1]+1 {

			j++
		}

		// Нужны минимум две соседние непустые строки.
		if j-i >= 2 {
			groupStart := len(text)
			groupEnd := 0

			for k := i; k < j; k++ {
				for _, r := range lineCandidates[lineNumbers[k]] {
					if r.Start < groupStart {
						groupStart = r.Start
					}

					if r.End > groupEnd {
						groupEnd = r.End
					}
				}
			}

			if groupStart < groupEnd {
				result = append(result, CodeRange{
					Start: groupStart,
					End:   groupEnd,
					Type:  "CODE",
				})
			}
		}

		i = j
	}

	return result
}

func findFencedCodeRanges(text string) []CodeRange {
	var ranges []CodeRange

	lines := strings.SplitAfter(text, "\n")
	offset := 0

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(
			strings.TrimSuffix(lines[i], "\n"),
			"\r",
		)

		trimmed := strings.TrimSpace(line)

		if len(trimmed) < 3 ||
			(trimmed[0] != '`' && trimmed[0] != '~') {

			offset += len(lines[i])
			continue
		}

		delim := trimmed[0]

		count := 0
		for count < len(trimmed) &&
			trimmed[count] == delim {

			count++
		}

		if count < 3 ||
			(delim == '`' && strings.Contains(trimmed[count:], "`")) {

			offset += len(lines[i])
			continue
		}

		blockStart := offset
		info := strings.ToLower(trimmed[count:])

		openLen := len(lines[i])
		searchOffset := offset + openLen
		closeEnd := -1

		for j := i + 1; j < len(lines); j++ {
			closeLine := strings.TrimSpace(
				strings.TrimSuffix(
					strings.TrimSuffix(lines[j], "\n"),
					"\r",
				),
			)

			if len(closeLine) >= count {
				k := 0

				for k < len(closeLine) &&
					closeLine[k] == delim {

					k++
				}

				if k >= count &&
					strings.TrimSpace(closeLine[k:]) == "" {

					closeEnd = searchOffset + len(lines[j])
					i = j
					break
				}
			}

			searchOffset += len(lines[j])
		}

		if closeEnd >= 0 {
			codeType := "CODE"

			if strings.Contains(info, "json") {
				codeType = "JSON"
			}

			ranges = append(ranges, CodeRange{
				Start: blockStart,
				End:   closeEnd,
				Type:  codeType,
			})

			offset = closeEnd
		} else {
			offset += openLen
		}
	}

	return ranges
}

func findBacktickRanges(text string) []CodeRange {
	var ranges []CodeRange

	matches := backtickRegexp.FindAllStringIndex(text, -1)

	for _, match := range matches {
		ranges = append(ranges, CodeRange{
			Start: match[0],
			End:   match[1],
			Type:  "CODE",
		})
	}

	return ranges
}

/*
findJSONRanges

JSON всё ещё ищем отдельно.

Tree-sitter JSON хорошо валидирует именно готовый
JSON-фрагмент, но не должен разбирать весь отчёт.
*/
func findJSONRanges(text string) []CodeRange {
	tTotal := time.Now()
	t0 := time.Now()
	candidates := findBracketRanges(text)
	dBrackets := time.Since(t0)

	var dValid time.Duration
	var nCandidates, nValid int
	nCandidates = len(candidates)

	var ranges []CodeRange

	t0 = time.Now()
	for _, candidate := range candidates {
		value := text[candidate.Start:candidate.End]

		tV := time.Now()
		ok := isValidJSON(value)
		dValid += time.Since(tV)
		if ok {
			candidate.Type = "JSON"

			ranges = append(ranges, candidate)
			nValid++
		}
	}
	dLoop := time.Since(t0)

	log.Printf("[DIAG] json total=%v brackets=%v validLoop=%v validParse=%v candidates=%d valid=%d textBytes=%d",
		time.Since(tTotal), dBrackets, dLoop, dValid, nCandidates, nValid, len(text))

	return ranges
}

func findBracketRanges(text string) []CodeRange {
	var ranges []CodeRange

	stack := make([]byte, 0)
	start := -1

	var quote byte
	escape := false

	for i := 0; i < len(text); i++ {
		c := text[i]

		if quote != 0 {
			if escape {
				escape = false
				continue
			}

			if c == '\\' {
				escape = true
				continue
			}

			if c == quote {
				quote = 0
			}

			continue
		}

		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}

		if c == '{' || c == '[' {
			if len(stack) == 0 {
				start = i
			}

			stack = append(stack, c)
			continue
		}

		if c != '}' && c != ']' {
			continue
		}

		if len(stack) == 0 {
			continue
		}

		open := stack[len(stack)-1]

		if (open == '{' && c != '}') ||
			(open == '[' && c != ']') {

			stack = stack[:0]
			start = -1

			continue
		}

		stack = stack[:len(stack)-1]

		if len(stack) == 0 && start >= 0 {
			ranges = append(ranges, CodeRange{
				Start: start,
				End:   i + 1,
			})

			start = -1
		}
	}

	return ranges
}

func isValidJSON(text string) bool {
	tree, err := jsonParser.Parse([]byte(text))

	if err != nil || tree == nil {
		return false
	}

	root := tree.RootNode()

	if root == nil {
		return false
	}

	return !root.HasError()
}

/*
findInlineStrongCallRanges — этап 6A, только уровень 1.

Сильное имя + "(" уже достаточно: write_test(), decode_complete(),
PyEnvCfg.write(), repo.index.diff(...), func.func(), jwt.decode(...).

Слабое имя (type(, startswith() не трогаем: уровень 2 с анализом
содержимого скобок здесь не реализуем. type("/var") остаётся прозой.

Граница — балансировка скобок от "(" с учётом кавычек, максимум
до конца строки: inline вызов не должен перетекать на prose.
*/
func findInlineStrongCallRanges(text string, protected []CodeRange) []CodeRange {
	var ranges []CodeRange

	matches := inlineStrongCallRegexp.FindAllStringIndex(text, -1)

	for _, match := range matches {
		openEnd := match[1] // индекс сразу после "("
		closeEnd, ok := matchBalancedParens(text, openEnd)
		if !ok {
			continue
		}
		// Этап 6B: цепочка после сильного вызова:
		// tornado.ioloop.IOLoop.current().start() — matchBalancedParens
		// останавливается после current(), остаток .start() терялся.
		// Расширяем только уже найденный сильный вызов, новые слабые
		// something() сильными не становятся.
		closeEnd = extendInlineCallChain(text, closeEnd)
		if isInsideCodeRange(match[0], closeEnd, protected) {
			continue
		}
		if strings.Contains(text[match[0]:closeEnd], "\n") {
			continue
		}

		// Этап 8: контекстный оператор `await` перед уже
		// подтверждённым сильным вызовом.
		//
		// Tree-sitter для "await axios.post(url)" отдаёт один
		// expression_statement 0-21: await лежит внутри
		// await_expression вместе с вызовом. Диапазон же начинал
		// строиться с имени вызова, поэтому await оставался WORD.
		//
		// Расширение применяется ТОЛЬКО к уже подтверждённому
		// диапазону: новых кандидатов не появляется, поэтому prose
		// вида "await the results of the analysis" (без сильного
		// вызова) остаётся WORD.
		rangeStart := awaitContextStart(text, match[0])

		ranges = append(ranges, CodeRange{
			Start: rangeStart,
			End:   closeEnd,
			Type:  "CODE",
		})
	}

	return ranges
}

/*
awaitContextStart

Возвращает начало контекстного оператора `await`, если он стоит
непосредственно перед уже подтверждённым сильным вызовом на той же
строке. Иначе возвращает start без изменений.

Правила намеренно строгие:

  - между `await` и вызовом допустимы только пробелы и табуляции;
    перенос строки означает многострочную конструкцию, которую
    inline-детектор обрабатывать не должен;
  - `await` должен быть отдельным словом, поэтому "myawait axios..."
    не расширяется. Граница слова проверяется через
    isInlineNameChar.

`return`, `throw` и `new` здесь намеренно НЕ добавляются: они также
затрагивают общий language-agnostic детектор и требуют отдельной
проверки на prose.
*/
func awaitContextStart(text string, start int) int {
	const keyword = "await"

	if start <= 0 {
		return start
	}

	i := start

	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}

	keywordStart := i - len(keyword)

	if keywordStart < 0 {
		return start
	}

	if text[keywordStart:i] != keyword {
		return start
	}

	// Граница слова слева: "myawait" не считается оператором.
	if keywordStart > 0 &&
		isInlineNameChar(text[keywordStart-1]) {

		return start
	}

	return keywordStart
}

/*
findIfBlockRanges — короткие явные statements.

Только if (...) { ... } с сильным синтаксисом внутри:
"{" после балансировки (...) плюс один из сигналов
";", "$", "~", "==", "!=", "->", "::", "return", "throw".

Голый if (...) без "{" CODE не даёт. Проза вида
"if the value is invalid" / "if (x) may appear" не подходит:
нет баланса (...) + "{". Универсальный if (...)->CODE не делаем.
*/
func findIfBlockRanges(text string, protected []CodeRange) []CodeRange {
	var ranges []CodeRange

	matches := ifBlockStartRegexp.FindAllStringIndex(text, -1)

	for _, match := range matches {
		condEnd, ok := matchBalancedParens(text, match[1])
		if !ok {
			continue
		}
		i := condEnd
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i++
		}
		if i >= len(text) || text[i] != '{' {
			continue
		}
		blockEnd, ok := matchBalancedBraces(text, i+1)
		if !ok {
			continue
		}
		candidate := text[match[0]:blockEnd]
		if !hasStrongStatementSignal(candidate) {
			continue
		}
		if isInsideCodeRange(match[0], blockEnd, protected) {
			continue
		}
		ranges = append(ranges, CodeRange{
			Start: match[0],
			End:   blockEnd,
			Type:  "CODE",
		})
	}

	return ranges
}

// hasStrongStatementSignal требует явный кодовый синтаксис внутри
// if-блока. Проза с if/return словами без ; $ ~ операторов не проходит.
func hasStrongStatementSignal(s string) bool {
	if strings.Contains(s, ";") {
		return true
	}
	if strings.Contains(s, "$") {
		return true
	}
	if strings.Contains(s, "~") {
		return true
	}
	for _, op := range []string{"==", "!=", "->", "::"} {
		if strings.Contains(s, op) {
			return true
		}
	}
	lowered := " " + strings.ToLower(s) + " "
	for _, kw := range []string{" return ", " throw "} {
		if strings.Contains(lowered, kw) {
			return true
		}
	}

	return false
}

// matchBalancedBraces ищет закрывающую "}" для "{" на позиции openEnd-1.
// Возвращает индекс сразу после "}". Кавычки и экранирование учитываются,
// вложенные "{" ... "}" поддерживаются.
func matchBalancedBraces(text string, openEnd int) (int, bool) {
	depth := 1
	var quote byte
	escape := false

	for i := openEnd; i < len(text); i++ {
		c := text[i]

		if quote != 0 {
			if escape {
				escape = false
				continue
			}
			if c == '\\' {
				escape = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}

		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}

		if c == '{' {
			depth++
			continue
		}

		if c == '}' {
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}

	return 0, false
}

// extendInlineCallChain продолжает уже найденный сильный inline вызов:
// ".method(...)" / ".method" / ".method().next()". Отдельное слабое
// something() сильным не становится — стартовать цепочку можно только
// от range из findInlineStrongCallRanges.
func extendInlineCallChain(text string, end int) int {
	for end < len(text) {
		i := end
		// Пробелы между ")" и "." не разрешаем: цепочка вида
		// foo() . bar() в прозе подозрительна, оставляем строгий ".":
		if text[i] != '.' {
			return end
		}
		i++

		nameStart := i
		for i < len(text) && isInlineNameChar(text[i]) {
			i++
		}
		if i == nameStart {
			return end
		}

		j := i
		for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
			j++
		}
		if j < len(text) && text[j] == '(' {
			closeEnd, ok := matchBalancedParens(text, j+1)
			if !ok {
				return end
			}
			if strings.Contains(text[end:closeEnd], "\n") {
				return end
			}
			end = closeEnd
			continue
		}

		// ".attr" без скобок: tornado.ioloop.IOLoop.current — край
		// цепочки. Дальнейший ".start()" обработает следующая итерация.
		if strings.Contains(text[end:i], "\n") {
			return end
		}
		end = i
	}

	return end
}

func isInlineNameChar(c byte) bool {
	return c == '_' || c == '$' ||
		(c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9')
}

// matchBalancedParens ищет закрывающую ")" для "(" на позиции openEnd-1.
// Возвращает индекс сразу после ")". Учитывает '...', "...", `...`
// и экранирование backslash. Вложенные "(" ... ")" поддерживаются.
func matchBalancedParens(text string, openEnd int) (int, bool) {
	depth := 1
	var quote byte
	escape := false

	for i := openEnd; i < len(text); i++ {
		c := text[i]

		if quote != 0 {
			if escape {
				escape = false
				continue
			}
			if c == '\\' {
				escape = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}

		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}

		if c == '(' {
			depth++
			continue
		}

		if c == ')' {
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}

	return 0, false
}

func isInsideCodeRange(
	start,
	end int,
	ranges []CodeRange,
) bool {
	for _, r := range ranges {
		if start >= r.Start &&
			end <= r.End {

			return true
		}
	}

	return false
}

func isLineInsideProtectedRange(
	start int,
	end int,
	ranges []CodeRange,
) bool {
	for _, r := range ranges {
		if start >= r.Start && end <= r.End {
			return true
		}
	}

	return false
}

/*
mergeCodeRanges

Теперь merge работает только как объединитель уже найденных
AST/явных диапазонов.

Он больше НЕ определяет структуру кода.
*/
func mergeCodeRanges(
	text string,
	ranges []CodeRange,
) []CodeRange {
	if len(ranges) == 0 {
		return ranges
	}

	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Start == ranges[j].Start {
			return ranges[i].End > ranges[j].End
		}

		return ranges[i].Start < ranges[j].Start
	})

	result := make([]CodeRange, 0, len(ranges))

	for _, current := range ranges {
		if current.Start < 0 ||
			current.End > len(text) ||
			current.Start >= current.End {

			continue
		}

		if len(result) == 0 {
			result = append(result, current)
			continue
		}

		last := &result[len(result)-1]

		// Полное вложение или пересечение.
		if current.Start <= last.End {
			if current.End > last.End {
				last.End = current.End
			}

			if current.Type == "CODE" {
				last.Type = "CODE"
			}

			continue
		}

		// Соседние подтверждённые конструкции объединяются,
		// если между ними нет пустой строки.
		gap := text[last.End:current.Start]

		if onlyWhitespaceOrComments(gap) &&
			!gapHasBlankLine(gap) {

			last.End = current.End

			if current.Type == "CODE" {
				last.Type = "CODE"
			}

			continue
		}

		result = append(result, current)
	}

	return result
}

func onlyWhitespaceOrComments(text string) bool {
	text = strings.TrimSpace(text)

	if text == "" {
		return true
	}

	for len(text) > 0 {
		if strings.HasPrefix(text, "//") {
			end := strings.IndexByte(text, '\n')

			if end == -1 {
				return true
			}

			text = strings.TrimSpace(text[end+1:])
			continue
		}

		if strings.HasPrefix(text, "/*") {
			end := strings.Index(text[2:], "*/")

			if end == -1 {
				return false
			}

			text = strings.TrimSpace(text[end+4:])
			continue
		}

		return false
	}

	return true
}

/*
gapHasBlankLine

Пустая строка между диапазонами означает визуальную границу
между независимыми фрагментами ("}\n\ncurl ...").

Комментарии границей не считаем: gap сюда приходит только если
onlyWhitespaceOrComments(gap) == true, пустую строку ищем по
переводу строк с учётом \r\n.
*/
func gapHasBlankLine(gap string) bool {
	normalized := strings.ReplaceAll(gap, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")

	lines := strings.Split(normalized, "\n")

	// Один перевод строки ("}\ncurl") — соседние строки,
	// склейка разрешена. Два и более ("\n\n") — пустая строка
	// между фрагментами, склейка запрещена.
	return len(lines) > 2
}

/*
----------------------------------------------------------------
STRUCTURED CODE DETECTION
----------------------------------------------------------------
*/

type codeLanguageSpec struct {
	Name     string
	Language *gotreesitter.Language
	Anchors  []*regexp.Regexp
	// DIAG-only: имена anchor'ов параллельно Anchors для статистики miss.
	AnchorNames []string
	NodeTypes   map[string]struct{}
}

func nodeTypeSet(types ...string) map[string]struct{} {
	result := make(map[string]struct{}, len(types))

	for _, t := range types {
		result[t] = struct{}{}
	}

	return result
}

var (
	jsVariableAnchor = regexp.MustCompile(
		`^\s*(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=`,
	)

	jsFunctionAnchor = regexp.MustCompile(
		`^\s*(?:export\s+)?(?:default\s+)?function\b`,
	)

	jsClassAnchor = regexp.MustCompile(
		`^\s*(?:export\s+)?(?:default\s+)?class\s+[A-Za-z_$][A-Za-z0-9_$]*`,
	)

	jsImportExportAnchor = regexp.MustCompile(
		`^\s*(?:import|export)\b`,
	)

	// JS return/throw statements.
	//
	// return_statement и throw_statement УЖЕ входят в JS NodeTypes
	// (см. codeLanguageSpecs), но anchor'а к ним не было, поэтому
	// "throw new Error(...)" и "return true;" до Tree-sitter не
	// доходили, хотя AST разбирает их безупречно.
	//
	// Правило намеренно узкое: только начало строки и только
	// ключевое слово. Всё остальное решает Tree-sitter:
	// проза вида "return to the previous section." anchor ловит,
	// но не является валидным JS и отбрасывается на HasError().
	jsReturnThrowAnchor = regexp.MustCompile(
		`^\s*(?:return|throw)\b`,
	)

	pythonDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:(?:async)\s+)?(?:def|class)\s+[A-Za-z_][A-Za-z0-9_]*`,
	)

	// Этап Python import: узкий anchor только для import /
	// from ... import ... . Общий assignment detector не вводим:
	// header = ... / version = 2 должны остаться прозой.
	// Дotted имена поддерживаем: import tornado.web, from a.b import c.
	pythonImportAnchor = regexp.MustCompile(
		`^\s*import\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?)*\s*$`,
	)

	pythonFromImportAnchor = regexp.MustCompile(
		`^\s*from\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*\s+import\s+(?:\(.+\)|[A-Za-z_*][A-Za-z0-9_]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*,\s*[A-Za-z_*][A-Za-z0-9_]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?)*)\s*$`,
	)

	// CHANGED:
	// Не разрешаем любой текст вида:
	// "if this is something:"
	// "for the following reason:"
	//
	// Для Python конструкции теперь отдельно описаны
	// характерные формы.
	pythonControlAnchor = regexp.MustCompile(
		`(?:` +
			`^\s*(?:if|elif|while)\s+.+:\s*$` +
			`|^\s*for\s+[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s+in\s+.+:\s*$` +
			`|^\s*with\s+.+:\s*$` +
			`|^\s*(?:try|finally)\s*:\s*$` +
			`|^\s*except(?:\s+.+)?\s*:\s*$` +
			`|^\s*match\s+.+:\s*$` +
			`)`,
	)

	cPreprocessorAnchor = regexp.MustCompile(
		`^\s*#\s*(?:include|define|if|ifdef|ifndef|elif|else|endif)\b`,
	)

	cStructAnchor = regexp.MustCompile(
		`^\s*typedef\s+(?:struct|union|enum)\b`,
	)

	cFunctionAnchor = regexp.MustCompile(
		`^\s*(?:(?:static|inline|extern|const|unsigned|signed|long|short)\s+)*(?:void|char|short|int|long|float|double|size_t|bool)\s+[A-Za-z_][A-Za-z0-9_]*\s*\(`,
	)

	cppDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:(?:public|private|protected|static|inline|virtual|explicit|constexpr|const|unsigned|signed|long|short)\s+)*(?:class|struct|union|enum|namespace)\s+[A-Za-z_][A-Za-z0-9_]*`,
	)

	cppFunctionAnchor = regexp.MustCompile(
		`^\s*(?:(?:static|inline|virtual|explicit|constexpr|const|unsigned|signed|long|short)\s+)*(?:void|char|short|int|long|float|double|auto|bool)\s+[A-Za-z_][A-Za-z0-9_:<>]*\s*\(`,
	)

	csharpDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:(?:public|private|protected|internal|static|abstract|sealed|partial)\s+)*(?:class|struct|interface|enum|record)\s+[A-Za-z_][A-Za-z0-9_]*`,
	)

	csharpMethodAnchor = regexp.MustCompile(
		`^\s*(?:(?:public|private|protected|internal|static|abstract|sealed|async|virtual|override|partial)\s+)+[A-Za-z_][A-Za-z0-9_<>,\[\]?]*\s+[A-Za-z_][A-Za-z0-9_]*\s*\(`,
	)

	javaDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:(?:public|private|protected|static|abstract|final|sealed)\s+)*(?:class|interface|enum|record)\s+[A-Za-z_][A-Za-z0-9_]*`,
	)

	javaMethodAnchor = regexp.MustCompile(
		`^\s*(?:(?:public|private|protected|static|abstract|final|synchronized|native)\s+)+[A-Za-z_][A-Za-z0-9_<>,\[\]?]*\s+[A-Za-z_][A-Za-z0-9_]*\s*\(`,
	)

	goDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:package|import|func|type)\b`,
	)

	goVarConstAnchor = regexp.MustCompile(
		`^\s*(?:var|const)\s+[A-Za-z_][A-Za-z0-9_]*\s*=`,
	)

	rustDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:(?:pub|async|unsafe|const|extern)\s+)*(?:fn|struct|enum|impl|trait|use|mod)\b`,
	)

	rustLetAnchor = regexp.MustCompile(
		`^\s*let\s+[A-Za-z_][A-Za-z0-9_]*\s*=`,
	)

	phpOpenTagAnchor = regexp.MustCompile(
		`^\s*<\?(?:php|=)`,
	)

	phpFunctionAnchor = regexp.MustCompile(
		`^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+[A-Za-z_][A-Za-z0-9_]*\s*\(`,
	)

	phpClassAnchor = regexp.MustCompile(
		`^\s*(?:(?:abstract|final)\s+)?(?:class|interface|trait)\s+[A-Za-z_][A-Za-z0-9_]*`,
	)

	phpControlAnchor = regexp.MustCompile(
		`^\s*(?:if|elseif|for|foreach|while|switch|catch)\s*\([^)]*\)\s*\{`,
	)

	phpAssignmentAnchor = regexp.MustCompile(
		`^\s*\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*`,
	)

	phpStatementAnchor = regexp.MustCompile(
		`^\s*(?:return|throw|echo)\b.*;\s*$`,
	)

	rubyDeclarationAnchor = regexp.MustCompile(
		`^\s*(?:def|class|module)\s+[A-Za-z_][A-Za-z0-9_!?=]*`,
	)

	rubyRequireAnchor = regexp.MustCompile(
		`^\s*require\s+['"]`,
	)

	// Минимальный фикс этапа 5: раньше Ruby терялся уже на anchor.
	// rubyDeclarationAnchor (def/class/module) и rubyRequireAnchor
	// не покрывают обычные верхнеуровневые строки скрипта:
	// total = 0, CSV.foreach(...) do, puts total.
	// Поэтому isSyntaxCandidate() отбрасывал их до Tree-sitter,
	// а NodeTypes без assignment всё равно бы их отклонил.
	// Добавляем только два узких anchor, без расширения архитектуры.
	rubyAssignmentAnchor = regexp.MustCompile(
		`^\s*[a-z_][A-Za-z0-9_]*\s*=\s*[^=>\s]`,
	)

	rubyCallAnchor = regexp.MustCompile(
		`^\s*(?:[A-Z][A-Za-z0-9_]*\s*\.\s*[a-z_][A-Za-z0-9_!?]*|(?:puts|print|p|pp)\b)`,
	)

	htmlElementAnchor = regexp.MustCompile(
		`^\s*<[A-Za-z][A-Za-z0-9:-]*(?:\s+[^>]*)?>`,
	)

	// CHANGED:
	// Bash разделён на strong и weak команды.
	//
	// Strong-команды достаточно характерны для shell.
	bashStrongCommandAnchor = regexp.MustCompile(
		`^\s*(?:` +
			`sudo|cd|cp|mv|rm|mkdir|chmod|chown|` +
			`curl|wget|grep|sed|awk|find|tar|` +
			`git|go|python|python3|pip|pip3|npm|node|` +
			`ssh|scp|docker|kubectl|systemctl|` +
			`xargs|tee|touch|ln|ps|kill|killall|` +
			`whoami|pwd|which|whereis|uname|` +
			`printf|eval|exec|unset` +
			`)\b`,
	)

	// CHANGED:
	// Эти слова встречаются в обычном английском тексте.
	// Например:
	//
	// Test the following scenario...
	// Check the command...
	//
	// Поэтому они сами по себе не являются достаточным
	// доказательством Bash.
	bashWeakCommandAnchor = regexp.MustCompile(
		`^\s*(?:` +
			`cat|less|more|head|tail|sort|uniq|cut|tr|` +
			`env|printenv|export|source|read|` +
			`test|true|false|echo|command|id` +
			`)\b`,
	)

	bashShellAnchor = regexp.MustCompile(
		`^\s*(?:` +
			`[A-Za-z_][A-Za-z0-9_]*=` +
			`|\./` +
			`)`,
	)
)

var codeLanguageSpecs = []codeLanguageSpec{
	{
		Name:     "Bash",
		Language: grammars.BashLanguage(),
		Anchors: []*regexp.Regexp{
			bashStrongCommandAnchor,
			bashWeakCommandAnchor,
			bashShellAnchor,
		},
		AnchorNames: []string{
			"strongCommand",
			"weakCommand",
			"shell",
		},
		NodeTypes: nodeTypeSet(
			"command",
			"pipeline",
			"redirected_statement",
		),
	},
	{
		Name:     "HTML",
		Language: grammars.HtmlLanguage(),
		Anchors: []*regexp.Regexp{
			htmlElementAnchor,
		},
		AnchorNames: []string{
			"element",
		},
		NodeTypes: nodeTypeSet(
			"element",
			"self_closing_tag",
			"start_tag",
		),
	},
	{
		Name:     "JavaScript",
		Language: grammars.JavascriptLanguage(),
		Anchors: []*regexp.Regexp{
			jsVariableAnchor,
			jsFunctionAnchor,
			jsClassAnchor,
			jsImportExportAnchor,
			jsReturnThrowAnchor,
		},
		AnchorNames: []string{
			"variable",
			"function",
			"class",
			"importExport",
			"returnThrow",
		},
		NodeTypes: nodeTypeSet(
			"lexical_declaration",
			"variable_declaration",
			"function_declaration",
			"class_declaration",
			"import_statement",
			"export_statement",
			"if_statement",
			"for_statement",
			"for_in_statement",
			"while_statement",
			"do_statement",
			"switch_statement",
			"try_statement",
			"throw_statement",
			"return_statement",
			"expression_statement",
		),
	},

	{
		Name:     "TypeScript",
		Language: grammars.TypescriptLanguage(),
		Anchors: []*regexp.Regexp{
			jsVariableAnchor,
			jsFunctionAnchor,
			jsClassAnchor,
			jsImportExportAnchor,
		},
		AnchorNames: []string{
			"variable",
			"function",
			"class",
			"importExport",
		},
		NodeTypes: nodeTypeSet(
			"lexical_declaration",
			"variable_declaration",
			"function_declaration",
			"class_declaration",
			"interface_declaration",
			"enum_declaration",
			"import_statement",
			"export_statement",
			"if_statement",
			"for_statement",
			"for_in_statement",
			"while_statement",
			"do_statement",
			"switch_statement",
			"try_statement",
			"throw_statement",
			"return_statement",
			"expression_statement",
		),
	},

	{
		Name:     "Python",
		Language: grammars.PythonLanguage(),
		Anchors: []*regexp.Regexp{
			pythonDeclarationAnchor,
			pythonControlAnchor,
			pythonImportAnchor,
			pythonFromImportAnchor,
		},
		AnchorNames: []string{
			"declaration",
			"control",
			"import",
			"fromImport",
		},
		NodeTypes: nodeTypeSet(
			"function_definition",
			"class_definition",
			"if_statement",
			"for_statement",
			"while_statement",
			"try_statement",
			"with_statement",
			"match_statement",
			"import_statement",
			"import_from_statement",
			"return_statement",
			"assignment",
			"augmented_assignment",
		),
	},

	{
		Name:     "C",
		Language: grammars.CLanguage(),
		Anchors: []*regexp.Regexp{
			cPreprocessorAnchor,
			cStructAnchor,
			cFunctionAnchor,
		},
		AnchorNames: []string{
			"preprocessor",
			"struct",
			"function",
		},
		NodeTypes: nodeTypeSet(
			"function_definition",
			"declaration",
			"struct_specifier",
			"enum_specifier",
			"type_definition",

			"preproc_include",
			"preproc_def",
			"preproc_function_def",
			"preproc_call",
			"preproc_if",
			"preproc_ifdef",
			"preproc_else",
			"preproc_elif",

			"if_statement",
			"for_statement",
			"while_statement",
			"switch_statement",
			"return_statement",
		),
	},

	{
		Name:     "C++",
		Language: grammars.CppLanguage(),
		Anchors: []*regexp.Regexp{
			cPreprocessorAnchor,
			cppDeclarationAnchor,
			cppFunctionAnchor,
		},
		AnchorNames: []string{
			"preprocessor",
			"declaration",
			"function",
		},
		NodeTypes: nodeTypeSet(
			"function_definition",
			"declaration",
			"class_specifier",
			"struct_specifier",
			"enum_specifier",
			"namespace_definition",
			"type_definition",

			"preproc_include",
			"preproc_def",
			"preproc_function_def",
			"preproc_call",
			"preproc_if",
			"preproc_ifdef",
			"preproc_else",
			"preproc_elif",

			"if_statement",
			"for_statement",
			"while_statement",
			"switch_statement",
			"return_statement",
		),
	},

	{
		Name:     "C#",
		Language: grammars.CSharpLanguage(),
		Anchors: []*regexp.Regexp{
			csharpDeclarationAnchor,
			csharpMethodAnchor,
		},
		AnchorNames: []string{
			"declaration",
			"method",
		},
		NodeTypes: nodeTypeSet(
			"method_declaration",
			"class_declaration",
			"struct_declaration",
			"interface_declaration",
			"namespace_declaration",
			"enum_declaration",
			"if_statement",
			"for_statement",
			"foreach_statement",
			"while_statement",
			"switch_statement",
			"return_statement",
		),
	},

	{
		Name:     "Java",
		Language: grammars.JavaLanguage(),
		Anchors: []*regexp.Regexp{
			javaDeclarationAnchor,
			javaMethodAnchor,
		},
		AnchorNames: []string{
			"declaration",
			"method",
		},
		NodeTypes: nodeTypeSet(
			"method_declaration",
			"class_declaration",
			"interface_declaration",
			"enum_declaration",
			"annotation_type_declaration",
			"if_statement",
			"for_statement",
			"enhanced_for_statement",
			"while_statement",
			"switch_expression",
			"return_statement",
		),
	},

	{
		Name:     "Go",
		Language: grammars.GoLanguage(),
		Anchors: []*regexp.Regexp{
			goDeclarationAnchor,
			goVarConstAnchor,
		},
		AnchorNames: []string{
			"declaration",
			"varConst",
		},
		NodeTypes: nodeTypeSet(
			"function_declaration",
			"method_declaration",
			"type_declaration",
			"var_declaration",
			"const_declaration",
			"short_var_declaration",
			"if_statement",
			"for_statement",
			"expression_switch_statement",
			"type_switch_statement",
			"return_statement",
		),
	},

	{
		Name:     "Rust",
		Language: grammars.RustLanguage(),
		Anchors: []*regexp.Regexp{
			rustDeclarationAnchor,
			rustLetAnchor,
		},
		AnchorNames: []string{
			"declaration",
			"let",
		},
		NodeTypes: nodeTypeSet(
			"function_item",
			"struct_item",
			"enum_item",
			"impl_item",
			"trait_item",
			"mod_item",
			"use_declaration",
			"let_declaration",
			"if_expression",
			"for_expression",
			"while_expression",
			"match_expression",
			"return_expression",
		),
	},

	{
		Name:     "PHP",
		Language: grammars.PhpLanguage(),
		Anchors: []*regexp.Regexp{
			phpFunctionAnchor,
			phpClassAnchor,
			phpControlAnchor,
			phpAssignmentAnchor,
			phpStatementAnchor,
		},
		AnchorNames: []string{
			"function",
			"class",
			"control",
			"assignment",
			"statement",
		},
		NodeTypes: nodeTypeSet(
			"function_definition",
			"class_declaration",
			"interface_declaration",
			"trait_declaration",
			"namespace_definition",
			"if_statement",
			"for_statement",
			"foreach_statement",
			"while_statement",
			"switch_statement",
			"expression_statement",
			"return_statement",
			"throw_expression",
		),
	},

	{
		Name:     "Ruby",
		Language: grammars.RubyLanguage(),
		Anchors: []*regexp.Regexp{
			rubyDeclarationAnchor,
			rubyRequireAnchor,
			rubyAssignmentAnchor,
			rubyCallAnchor,
		},
		AnchorNames: []string{
			"declaration",
			"require",
			"assignment",
			"call",
		},
		NodeTypes: nodeTypeSet(
			"method",
			"class",
			"module",
			"if",
			"while",
			"until",
			"for",
			"call",
			// Минимальный фикс этапа 5: без этих типов Tree-sitter
			// подтверждал только require/call, а total = 0 / store = []
			// отбрасывались в findStrongNodeAtOffset.
			"assignment",
			"operator_assignment",
		),
	},
}

func findStructuredCodeRanges(
	text string,
	protected []CodeRange,
) []CodeRange {
	tTotal := time.Now()
	var dSplit, dCandidate, dProtectedCheck, dAnchors, dParse, dBashGuard time.Duration
	var nLines, nNonEmpty, nCandidates, nParseCalls, nParseOK int
	var ranges []CodeRange
	// Miss-кэш живёт только внутри одного tokenize(): text разный —
	// ключи (spec,start) нельзя переиспользовать между вызовами.
	structuredMissCache = map[structuredMissKey]struct{}{}

	t0 := time.Now()
	lines := strings.SplitAfter(text, "\n")

	lineStarts := make([]int, len(lines))

	offset := 0

	for i, line := range lines {
		lineStarts[i] = offset
		offset += len(line)
	}
	dSplit = time.Since(t0)
	nLines = len(lines)

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		raw := strings.TrimSpace(line)

		if raw == "" {
			continue
		}
		nNonEmpty++

		// CHANGED:
		// Candidate теперь является только дешёвым предварительным
		// фильтром. Само решение о том, похожа ли строка на конкретный
		// язык, всё равно принимается через его anchor ниже.
		tC := time.Now()
		cand := isSyntaxCandidate(raw)
		dCandidate += time.Since(tC)
		if !cand {
			continue
		}
		nCandidates++

		tP := time.Now()
		inside := isLineInsideProtectedRange(
			lineStarts[i],
			lineStarts[i]+len(line),
			protected,
		)
		dProtectedCheck += time.Since(tP)
		if inside {
			continue
		}

		startInLine := strings.Index(line, raw)

		if startInLine < 0 {
			continue
		}

		start := lineStarts[i] + startInLine

		for _, spec := range codeLanguageSpecs {
			tA := time.Now()
			matched := matchesCodeAnchor(raw, spec.Anchors)
			dAnchors += time.Since(tA)

			// NOTE(DIAG): шумные per-line логи временно приглушены,
			// чтобы не искажать замер на большом тексте.
			// log.Printf(
			// 	"[ANCHOR CHECK] language=%s matched=%v text=%q",
			// 	spec.Name,
			// 	matched,
			// 	debugPreview(raw),
			// )

			if !matched {
				continue
			}
			// DIAG-only: какой anchor сработал (порядок как в matcher).
			anchorKey := spec.Name + "/" + matchedAnchorName(raw, spec)
			parseDiagAnchorHits[anchorKey]++

			// CHANGED:
			// Слабые Bash-команды ("test", "echo", "cat", "id" ...)
			// требуют дополнительного технического сигнала.
			if spec.Name == "Bash" &&
				bashWeakCommandAnchor.MatchString(raw) {
				tB := time.Now()
				hasSig := hasCodeSignal(raw)
				dBashGuard += time.Since(tB)
				if !hasSig {
					// log.Printf(
					// 	"[BASH SKIP WEAK] text=%q reason=no-code-signal",
					// 	debugPreview(raw),
					// )

					continue
				}
			}

			tPa := time.Now()
			missKey := structuredMissKey{spec: spec.Name, start: start}
			// DIAG-only: уход в Parse по данному anchor.
			parseDiagAnchorParse[anchorKey]++
			parseDiagSpecCalls[spec.Name]++
			if _, isMiss := structuredMissCache[missKey]; isMiss {
				dParse += time.Since(tPa)
				continue
			}
			nodeType, end, ok := parseStructuredCode(
				text,
				start,
				spec,
			)
			dParse += time.Since(tPa)
			nParseCalls++
			if !ok || end <= start {
				structuredMissCache[missKey] = struct{}{}
				continue
			}
			nParseOK++
			// DIAG-only: Parse дал OK по данному anchor.
			parseDiagAnchorOK[anchorKey]++
			parseDiagSpecOK[spec.Name]++

			// log.Printf(
			// 	"[AST CODE] language=%s node=%s bytes=%d-%d text=%q",
			// 	spec.Name,
			// 	nodeType,
			// 	start,
			// 	end,
			// 	debugPreview(text[start:end]),
			// )
			_ = nodeType

			ranges = append(ranges, CodeRange{
				Start: start,
				End:   end,
				Type:  "CODE",
			})

			// Для Bash каждая строка анализируется отдельно.
			// Его AST уже ограничен одной строкой.
			if spec.Name != "Bash" {
				for i+1 < len(lines) &&
					lineStarts[i+1] < end {

					i++
				}
			}

			break
		}
	}

	log.Printf("[DIAG] structured total=%v split=%v candidate=%v protectedCheck=%v anchors=%v parse=%v bashGuard=%v lines=%d nonEmpty=%d candidates=%d parseCalls=%d parseOK=%d ranges=%d parseTreeSitterTotal=%v parse=%v walk=%v bytes=%d win1=%d win2=%d full=%d callsByLang=%v parseByLang=%v",
		time.Since(tTotal), dSplit, dCandidate, dProtectedCheck, dAnchors, dParse, dBashGuard, nLines, nNonEmpty, nCandidates, nParseCalls, nParseOK, len(ranges), parseDiagTotal, parseDiagParse, parseDiagWalk, parseDiagBytes, parseDiagWin1, parseDiagWin2, parseDiagFull, parseDiagCallsByLang, parseDiagByLang)

	// DIAG-only: сбрасываем агрегаты, чтобы следующий вызов tokenize()
	// не суммировал время предыдущего прогона.
	// Итоговую miss-таблицу печатаем ДО сброса.
	logAnchorMissStats()
	resetAnchorMissStats()
	parseDiagTotal = 0
	parseDiagCalls = 0
	parseDiagCallsByLang = map[string]int{}
	parseDiagBytes = 0
	parseDiagWin1 = 0
	parseDiagWin2 = 0
	parseDiagFull = 0
	parseDiagParse = 0
	parseDiagWalk = 0
	parseDiagByLang = map[string]time.Duration{}

	return ranges
}

func matchesCodeAnchor(
	line string,
	anchors []*regexp.Regexp,
) bool {
	for _, anchor := range anchors {
		if anchor.MatchString(line) {
			return true
		}
	}

	return false
}

// DIAG-only: имя первого совпавшего anchor ("" если нет).
// Порядок тот же, что в matchesCodeAnchor: первый match побеждает.
func matchedAnchorName(line string, spec codeLanguageSpec) string {
	for idx, anchor := range spec.Anchors {
		if anchor.MatchString(line) {
			if idx < len(spec.AnchorNames) {
				return spec.AnchorNames[idx]
			}
			return "anchor#" + strconv.Itoa(idx)
		}
	}
	return ""
}

// DIAG-only: агрегированная miss-статистика: calls/ok/miss по языкам
// и hits/parse/ok по anchor'ам. Только лог, алгоритм не меняет.
// calls/ok здесь — попытки parseStructuredCode (сырые Parse лежат
// в parseDiagCallsByLang и больше из-за ретраев окон).
func logAnchorMissStats() {
	type specRow struct {
		calls int
		ok    int
	}
	_ = specRow{}
	// По языкам: calls/parse берём из parseDiagCallsByLang,
	// ok — из parseDiagSpecOK.
	langs := map[string]struct{}{}
	for k := range parseDiagCallsByLang {
		langs[k] = struct{}{}
	}
	for k := range parseDiagSpecOK {
		langs[k] = struct{}{}
	}
	keys := make([]string, 0, len(langs))
	for k := range langs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		calls := parseDiagCallsByLang[k]
		ok := parseDiagSpecOK[k]
		miss := calls - ok
		if miss < 0 {
			miss = 0
		}
		log.Printf("[DIAG] miss lang=%s calls=%d ok=%d miss=%d", k, calls, ok, miss)
	}
	// По anchor'ам: ключ "Lang/anchor".
	akeys := map[string]struct{}{}
	for k := range parseDiagAnchorHits {
		akeys[k] = struct{}{}
	}
	for k := range parseDiagAnchorParse {
		akeys[k] = struct{}{}
	}
	for k := range parseDiagAnchorOK {
		akeys[k] = struct{}{}
	}
	alist := make([]string, 0, len(akeys))
	for k := range akeys {
		alist = append(alist, k)
	}
	sort.Strings(alist)
	for _, k := range alist {
		hits := parseDiagAnchorHits[k]
		parse := parseDiagAnchorParse[k]
		ok := parseDiagAnchorOK[k]
		miss := parse - ok
		if miss < 0 {
			miss = 0
		}
		log.Printf("[DIAG] miss anchor=%s hits=%d parse=%d ok=%d miss=%d", k, hits, parse, ok, miss)
	}
}

func resetAnchorMissStats() {
	parseDiagSpecCalls = map[string]int{}
	parseDiagSpecOK = map[string]int{}
	parseDiagAnchorHits = map[string]int{}
	parseDiagAnchorParse = map[string]int{}
	parseDiagAnchorOK = map[string]int{}
}

/*
isSyntaxCandidate

Первичный дешёвый фильтр.

Он НЕ должен решать, является ли строка кодом.
Его задача только не отдавать Tree-sitter каждую строку отчёта.

Поэтому здесь находятся очевидные generic-сигналы:
- assignment;
- control/declaration keywords;
- preprocessor;
- HTML opening tag.

Конкретные language anchors проверяются отдельно.
*/
func isSyntaxCandidate(line string) bool {
	if syntaxCandidateRegexp.MatchString(line) {
		return true
	}

	// CHANGED:
	// Generic regex не обязан знать синтаксис каждого языка.
	//
	// Например C#:
	//     public MyClass(...)
	//
	// Java:
	//     public void foo(...)
	//
	// HTML:
	//     <div>
	//
	// Поэтому после дешёвого generic-фильтра даём шанс
	// конкретным anchors.
	for _, spec := range codeLanguageSpecs {
		if matchesCodeAnchor(line, spec.Anchors) {
			return true
		}
	}

	return false
}

/*
hasCodeSignal

Дополнительный guard только для слабых Bash-команд.

Идея:
слово "test", "echo", "cat", "id" и т.п. само по себе
ничего не доказывает.

Но если рядом есть характерный shell-сигнал:

	$
	>
	|
	&&
	||
	;
	путь
	URL
	флаг
	assignment
	файл

то вероятность Bash-конструкции существенно выше.
*/
func hasCodeSignal(line string) bool {
	if line == "" {
		return false
	}

	// Shell variables / command substitution.
	if strings.Contains(line, "$") {
		return true
	}

	// Pipeline / command chaining.
	if strings.Contains(line, "|") ||
		strings.Contains(line, "&&") ||
		strings.Contains(line, "||") {
		return true
	}

	// Redirects.
	if strings.Contains(line, ">") ||
		strings.Contains(line, "<") {
		return true
	}

	// Command separator.
	if strings.Contains(line, ";") {
		return true
	}

	// Assignment.
	if bashAssignRegexp.MatchString(line) {
		return true
	}

	// Options.
	if bashOptionRegexp.MatchString(line) {
		return true
	}

	// URL.
	if strings.Contains(line, "://") {
		return true
	}

	// Paths.
	fields := strings.Fields(line)

	for _, field := range fields {
		if strings.HasPrefix(field, "./") ||
			strings.HasPrefix(field, "../") ||
			strings.HasPrefix(field, "/") {

			return true
		}

		if isFile(field) {
			return true
		}
	}

	return false
}

/*
parseStructuredCode

Главное отличие от старой архитектуры:

мы НЕ считаем скобки,
НЕ ищем ';',
НЕ решаем, сколько следующих строк принадлежат коду.

Parser получает текст начиная с подозрительной конструкции
и сам строит AST.

Если в отчёте есть отдельная строка "...",
мы воспринимаем её как явно указанный автором конец
неполного фрагмента.
*/

func parseStructuredCode(
	text string,
	start int,
	spec codeLanguageSpec,
) (string, int, bool) {

	// OPT: парсим ограниченное окно вместо text[start:] целиком.
	// Окно = следующие K строк от start (не байты): кодовые узлы
	// обычно занимают единицы строк, а прозу дальше парсить незачем.
	// Окно принимаем только если сильный узел целиком внутри и не
	// касается границы (иначе мог быть обрезан — расширяем).
	// Fallback до полного хвоста сохраняет старую семантику 1:1.
	if spec.Name != "Bash" {
		winIdx := 0
		for _, nlines := range []int{6, 25} {
			winIdx++
			limit := windowLimitByLines(text, start, nlines)
			nodeType, end, ok, truncated := parseStructuredWindow(text, start, spec, limit)
			if ok && !truncated {
				if winIdx == 1 {
					parseDiagWin1++
				} else {
					parseDiagWin2++
				}
				return nodeType, end, true
			}
			if ok && truncated && limit == len(text)-start {
				if winIdx == 1 {
					parseDiagWin1++
				} else {
					parseDiagWin2++
				}
				return nodeType, end, true
			}
			_ = nodeType
			_ = end
		}
		// Полный хвост как раньше.
		nodeType, end, ok, _ := parseStructuredWindow(text, start, spec, len(text)-start)
		if ok {
			parseDiagFull++
		}
		return nodeType, end, ok
	}

	sourceText := text[start:]

	if lineEnd := strings.IndexByte(sourceText, '\n'); lineEnd >= 0 {
		sourceText = sourceText[:lineEnd]
	}

	targetOffset := 0

	/*
		PHP grammar ожидает PHP-контекст.
		Если в отчёте дан голый PHP-код:

		public function foo() {
		    ...
		}

		добавляем искусственный <?php.
	*/
	if spec.Name == "PHP" &&
		!phpOpenTagAnchor.MatchString(strings.TrimSpace(sourceText)) {

		const phpPrefix = "<?php\n"

		sourceText = phpPrefix + sourceText
		targetOffset = len(phpPrefix)
	}

	source := []byte(sourceText)

	if len(source) == 0 {
		return "", 0, false
	}

	tPar0 := time.Now()
	parser := gotreesitter.NewParser(spec.Language)

	tree, err := parser.Parse(source)
	dPar := time.Since(tPar0)
	parseDiagTotal += dPar
	parseDiagCalls++
	parseDiagByLang[spec.Name] += dPar

	if err != nil || tree == nil {
		return "", 0, false
	}

	defer tree.Release()

	root := tree.RootNode()

	if root == nil {
		return "", 0, false
	}

	if spec.Name == "Bash" {
		return parseBashCommand(
			text,
			start,
			source,
			root,
			spec.Language,
		)
	}

	node := findStrongNodeAtOffset(
		root,
		spec.Language,
		spec.NodeTypes,
		targetOffset,
	)

	if node == nil || node.HasError() {
		return "", 0, false
	}

	nodeEnd := int(node.EndByte())

	if nodeEnd <= targetOffset ||
		nodeEnd > len(source) {

		return "", 0, false
	}

	/*
		Node coordinates относятся к source,
		где для PHP может быть добавлен <?php\n.

		Возвращаем координату относительно
		исходного текста отчёта.
	*/
	end := start + (nodeEnd - targetOffset)

	return node.Type(spec.Language), end, true
}

// windowLimitByLines возвращает длину окна от start, покрывающую
// следующие nlines строк (включая частичную первую). Если строк
// меньше — возвращает остаток текста (эквивалент полного хвоста).
func windowLimitByLines(text string, start, nlines int) int {
	if start < 0 {
		start = 0
	}
	if start >= len(text) {
		return 0
	}
	if nlines <= 0 {
		return len(text) - start
	}
	pos := start
	seen := 0
	for pos < len(text) && seen < nlines {
		if text[pos] == '\n' {
			seen++
		}
		pos++
	}
	return pos - start
}

// parseStructuredWindow парсит text[start:start+limit] (или хвост, если
// меньше) и ищет сильный узел в targetOffset. Возвращает truncated=true,
// если узел касается границы окна: тогда окно могло его обрезать и
// вызыватель должен расширить окно вплоть до полного хвоста.
// При limit >= остатка поведение 1:1 совпадает со старым полным парсингом.
func parseStructuredWindow(
	text string,
	start int,
	spec codeLanguageSpec,
	limit int,
) (string, int, bool, bool) {
	rest := len(text) - start
	if rest <= 0 {
		return "", 0, false, false
	}
	if limit <= 0 || limit > rest {
		limit = rest
	}
	fullTail := limit == rest

	sourceText := text[start : start+limit]

	targetOffset := 0

	// PHP-prefix решаем по полному хвосту (как раньше), а не по окну:
	// иначе обрезанное окно могло изменить TrimSpace/anchor-проверку.
	if spec.Name == "PHP" &&
		!phpOpenTagAnchor.MatchString(strings.TrimSpace(text[start:])) {

		const phpPrefix = "<?php\n"

		sourceText = phpPrefix + sourceText
		targetOffset = len(phpPrefix)
	}

	source := []byte(sourceText)

	if len(source) == 0 {
		return "", 0, false, false
	}

	tPar0 := time.Now()
	parser := structuredParser(spec)

	tree, err := parser.Parse(source)
	dPar := time.Since(tPar0)
	parseDiagTotal += dPar
	parseDiagParse += dPar
	parseDiagCalls++
	parseDiagByLang[spec.Name] += dPar
	parseDiagCallsByLang[spec.Name]++
	parseDiagBytes += int64(len(source))

	if err != nil || tree == nil {
		return "", 0, false, !fullTail
	}

	defer tree.Release()

	tW0 := time.Now()
	root := tree.RootNode()

	if root == nil {
		parseDiagWalk += time.Since(tW0)
		return "", 0, false, !fullTail
	}

	node := findStrongNodeAtOffset(
		root,
		spec.Language,
		spec.NodeTypes,
		targetOffset,
	)

	if node == nil {
		parseDiagWalk += time.Since(tW0)
		// Узла нет в этом окне: возможно, ему не хватило окна.
		return "", 0, false, !fullTail
	}
	nodeErr := node.HasError()
	nodeEnd := int(node.EndByte())
	nodeTypeStr := ""
	if !nodeErr {
		nodeTypeStr = node.Type(spec.Language)
	}
	parseDiagWalk += time.Since(tW0)

	if nodeErr {
		return "", 0, false, !fullTail
	}

	if nodeEnd <= targetOffset ||
		nodeEnd > len(source) {

		return "", 0, false, !fullTail
	}

	// Узел упирается в границу окна: вероятно обрезан, расширяем.
	// Запас 1 байт: nodeEnd == len(source) означает касание конца.
	if !fullTail && nodeEnd >= len(source)-1 {
		end := start + (nodeEnd - targetOffset)
		return nodeTypeStr, end, true, true
	}

	end := start + (nodeEnd - targetOffset)

	return nodeTypeStr, end, true, false
}

func findStrongNodeAtOffset(
	root *gotreesitter.Node,
	language *gotreesitter.Language,
	allowed map[string]struct{},
	targetOffset int,
) *gotreesitter.Node {

	if root == nil {
		return nil
	}

	var find func(*gotreesitter.Node) *gotreesitter.Node

	find = func(node *gotreesitter.Node) *gotreesitter.Node {
		if node == nil {
			return nil
		}

		start := int(node.StartByte())
		end := int(node.EndByte())

		// Узел полностью находится до нужной позиции.
		if end <= targetOffset {
			return nil
		}

		// Узел начинается уже после нужной позиции.
		if start > targetOffset {
			return nil
		}

		nodeType := node.Type(language)

		if start == targetOffset {
			if _, ok := allowed[nodeType]; ok {
				return node
			}
		}

		for _, child := range node.Children() {
			found := find(child)

			if found != nil {
				return found
			}
		}

		return nil
	}

	return find(root)
}

func findHTMLRanges(text string) []CodeRange {
	var ranges []CodeRange

	matches := htmlCodeRegexp.FindAllStringIndex(text, -1)

	for _, match := range matches {
		ranges = append(ranges, CodeRange{
			Start: match[0],
			End:   match[1],
			Type:  "CODE",
		})
	}

	return ranges
}

func findPHPBlockRanges(text string) []CodeRange {
	var ranges []CodeRange

	matches := phpBlockRegexp.FindAllStringIndex(text, -1)

	for _, match := range matches {
		ranges = append(ranges, CodeRange{
			Start: match[0],
			End:   match[1],
			Type:  "CODE",
		})
	}

	return ranges
}

func parseBashCommand(
	text string,
	start int,
	source []byte,
	root *gotreesitter.Node,
	language *gotreesitter.Language,
) (string, int, bool) {
	if root == nil {
		return "", 0, false
	}

	var command *gotreesitter.Node

	var find func(*gotreesitter.Node)

	find = func(node *gotreesitter.Node) {
		if node == nil || command != nil {
			return
		}

		if node.Type(language) == "command" {
			command = node
			return
		}

		for _, child := range node.Children() {
			find(child)

			if command != nil {
				return
			}
		}
	}

	find(root)

	if command == nil || command.HasError() {
		return "", 0, false
	}

	startByte := int(command.StartByte())
	endByte := int(command.EndByte())

	if startByte < 0 ||
		endByte <= startByte ||
		endByte > len(source) {

		return "", 0, false
	}

	commandEnd := findBashCodeEnd(
		command,
		source,
		language,
	)

	if commandEnd <= 0 {
		return "", 0, false
	}

	commandText := string(source[startByte:commandEnd])

	// NOTE(DIAG): приглушено на время замеров.
	// log.Printf(
	// 	"[BASH CODE RANGE] bytes=%d-%d text=%q",
	// 	startByte,
	// 	commandEnd,
	// 	commandText,
	// )
	_ = commandText

	return "command", start + commandEnd, true
}

func getBashCommandName(
	command *gotreesitter.Node,
	source []byte,
	language *gotreesitter.Language,
) string {
	if command == nil {
		return ""
	}

	for _, child := range command.Children() {
		if child.Type(language) == "command_name" {
			start := int(child.StartByte())
			end := int(child.EndByte())

			if start >= 0 && end > start && end <= len(source) {
				return string(source[start:end])
			}
		}
	}

	return ""
}

func isBashTechnicalWord(s string) bool {
	if s == "" {
		return false
	}

	// Опции: -X, -H, --verbose, --output=file
	if strings.HasPrefix(s, "-") {
		return true
	}

	// URL
	if strings.Contains(s, "://") {
		return true
	}

	// Переменная / присваивание
	if strings.Contains(s, "=") {
		return true
	}

	// Относительный или абсолютный путь
	if strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "/") {
		return true
	}

	// Файл с известным расширением
	if isFile(s) {
		return true
	}

	return false
}

func findBashCodeEnd(
	command *gotreesitter.Node,
	source []byte,
	language *gotreesitter.Language,
) int {
	if command == nil {
		return 0
	}

	children := command.Children()

	end := 0
	optionValue := false
	seenCommand := false

	for _, child := range children {
		nodeType := child.Type(language)

		start := int(child.StartByte())
		childEnd := int(child.EndByte())

		if start < 0 || childEnd <= start || childEnd > len(source) {
			continue
		}

		value := string(source[start:childEnd])

		switch nodeType {
		case "variable_assignment":
			end = childEnd

		case "command_name":
			end = childEnd
			seenCommand = true

		case "word":
			if !seenCommand {
				continue
			}

			if optionValue {
				end = childEnd
				optionValue = false
				continue
			}

			if strings.HasPrefix(value, "-") {
				end = childEnd
				optionValue = true
				continue
			}

			if isBashSubcommand(value) {
				end = childEnd
				continue
			}

			if isBashTechnicalWord(value) {
				end = childEnd
				continue
			}

			// Обычное слово после уже найденной команды:
			// считаем, что это потенциальное начало prose.
			if end > 0 {
				return end
			}

			end = childEnd
		}
	}

	return end
}

func isBashSubcommand(s string) bool {
	switch s {
	case
		"status",
		"clone",
		"pull",
		"push",
		"fetch",
		"checkout",
		"switch",
		"branch",
		"log",
		"diff",
		"add",
		"commit",
		"reset",
		"merge",
		"rebase",
		"restart",
		"start",
		"stop",
		"enable",
		"disable",
		"reload":
		return true
	}

	return false
}
